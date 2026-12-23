package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// A very small LDAP client for the directory section. It knows three messages:
// bind (sign in), search and unbind (sign out). LDAP's messages for adding,
// changing, renaming or deleting aren't here, so the agent can't write to a
// directory even if its account could. It never sends a password without TLS.

type ldapConn struct {
	c  net.Conn
	r  *bufio.Reader
	id int
}

const (
	ldapWait    = 60 * time.Second // for one answer
	ldapLargest = 32 << 20         // one entry
	ldapPage    = 500
)

// LDAP uses a small part of ASN.1: a tag, a length, a content.
func ber(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x10000:
		out = append(out, 0x82, byte(n>>8), byte(n))
	default:
		out = append(out, 0x84, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func berText(tag byte, s string) []byte { return ber(tag, []byte(s)) }

func berInt(tag byte, n int) []byte {
	b := []byte{byte(n)}
	for n > 127 || n < -128 {
		n >>= 8
		b = append([]byte{byte(n)}, b...)
	}
	return ber(tag, b)
}

var errBER = errors.New("the directory sent something that isn't LDAP")

// cut takes the first element off b.
func cut(b []byte) (tag byte, body, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errBER
	}
	tag, n, at := b[0], int(b[1]), 2
	if n >= 0x80 {
		size := n & 0x7f
		if size < 1 || size > 4 || len(b) < 2+size {
			return 0, nil, nil, errBER
		}
		n = 0
		for _, x := range b[2 : 2+size] {
			n = n<<8 | int(x)
		}
		at += size
	}
	if n < 0 || n > len(b)-at {
		return 0, nil, nil, errBER
	}
	return tag, b[at : at+n], b[at+n:], nil
}

func number(b []byte) (n int) {
	for _, x := range b {
		n = n<<8 | int(x)
	}
	return n
}

// Filters.
func has(attr string) []byte       { return berText(0x87, attr) }
func is(attr, v string) []byte     { return ber(0xa3, berText(4, attr), berText(4, v)) }
func atLeast(a, v string) []byte   { return ber(0xa5, berText(4, a), berText(4, v)) }
func anyOf(parts ...[]byte) []byte { return ber(0xa1, parts...) }
func allOf(parts ...[]byte) []byte { return ber(0xa0, parts...) }
func not(f []byte) []byte          { return ber(0xa2, f) }

// dialLDAP connects with TLS from the first byte (port 636), or from the first
// message on port 389. The server must show a certificate this machine trusts.
func dialLDAP(server, ca string) (*ldapConn, error) {
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		host, port = server, "636"
	}
	t := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, err
		}
		t.RootCAs = x509.NewCertPool()
		if !t.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate", ca)
		}
	}
	d := &net.Dialer{Timeout: 15 * time.Second}
	c, err := d.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	l := &ldapConn{c: c, r: bufio.NewReader(c)}
	if port == "389" || port == "3268" {
		op, err := l.ask(ber(0x77, berText(0x80, "1.3.6.1.4.1.1466.20037"))) // "switch to TLS"
		if err == nil {
			err = result(op, 0x78)
		}
		if err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("the server refuses TLS on port %s: %w", port, err)
		}
	}
	s := tls.Client(c, t)
	_ = s.SetDeadline(time.Now().Add(15 * time.Second))
	if err := s.Handshake(); err != nil {
		_ = c.Close()
		return nil, err
	}
	l.c, l.r = s, bufio.NewReader(s)
	return l, nil
}

func (l *ldapConn) send(op []byte, controls ...[]byte) error {
	l.id++
	parts := [][]byte{berInt(2, l.id), op}
	if len(controls) > 0 {
		parts = append(parts, ber(0xa0, controls...))
	}
	_ = l.c.SetDeadline(time.Now().Add(ldapWait))
	_, err := l.c.Write(ber(0x30, parts...))
	return err
}

// next reads one message: its operation, and the controls after it.
func (l *ldapConn) next() (op, controls []byte, err error) {
	_ = l.c.SetDeadline(time.Now().Add(ldapWait))
	head, err := l.r.Peek(2)
	if err != nil {
		return nil, nil, err
	}
	n, at := int(head[1]), 2
	if n >= 0x80 {
		size := n & 0x7f
		if size < 1 || size > 4 {
			return nil, nil, errBER
		}
		if head, err = l.r.Peek(2 + size); err != nil {
			return nil, nil, err
		}
		n, at = number(head[2:2+size]), 2+size
	}
	if n < 0 || n > ldapLargest {
		return nil, nil, errBER
	}
	raw := make([]byte, at+n)
	if _, err := io.ReadFull(l.r, raw); err != nil {
		return nil, nil, err
	}
	_, body, _, err := cut(raw)
	if err != nil {
		return nil, nil, err
	}
	_, id, rest, err := cut(body)
	if err != nil {
		return nil, nil, err
	}
	if number(id) != l.id {
		return nil, nil, errors.New("the directory ended the connection")
	}
	_, _, controls, err = cut(rest)
	return rest[:len(rest)-len(controls)], controls, err
}

func (l *ldapConn) ask(op []byte) ([]byte, error) {
	if err := l.send(op); err != nil {
		return nil, err
	}
	answer, _, err := l.next()
	return answer, err
}

// result reads the code of an answer: nil when it went well.
func result(op []byte, want byte) error {
	tag, body, _, err := cut(op)
	if err != nil || tag != want {
		return errBER
	}
	_, code, rest, err := cut(body)
	if err != nil {
		return err
	}
	if number(code) == 0 {
		return nil
	}
	_, _, rest, _ = cut(rest)
	_, text, _, _ := cut(rest)
	return ldapError{number(code), string(text)}
}

type ldapError struct {
	code int
	text string
}

func (e ldapError) Error() string {
	switch e.code {
	case 49:
		for data, why := range map[string]string{"data 532": "its password has expired", "data 533": "it is disabled", "data 701": "it has expired", "data 773": "it must change its password first", "data 775": "it is locked"} {
			if strings.Contains(e.text, data) {
				return "the reading account can't sign in: " + why
			}
		}
		return "the reading account can't sign in: wrong name or password"
	case 50:
		return "the reading account may not read this"
	case 32:
		return "not found"
	}
	return "the directory answered with error " + strconv.Itoa(e.code)
}

func (l *ldapConn) bind(user, password string) error {
	if password == "" {
		return errors.New("the password file is empty")
	}
	op, err := l.ask(ber(0x60, berInt(2, 3), berText(4, user), berText(0x80, password)))
	if err != nil {
		return err
	}
	return result(op, 0x61)
}

func (l *ldapConn) close() {
	_ = l.send([]byte{0x42, 0})
	_ = l.c.Close()
}

// entry is one object of the directory. Names of attributes are in lower case.
type entry struct {
	dn    string
	attrs map[string][][]byte
}

func (e *entry) text(attr string) string {
	if v := e.attrs[strings.ToLower(attr)]; len(v) > 0 {
		return string(v[0])
	}
	return ""
}

func (e *entry) texts(attr string) []string {
	out := []string{}
	for _, v := range e.attrs[strings.ToLower(attr)] {
		out = append(out, string(v))
	}
	return out
}

func (e *entry) number(attr string) int64 {
	n, _ := strconv.ParseInt(e.text(attr), 10, 64)
	return n
}

func (e *entry) raw(attr string) []byte {
	if v := e.attrs[strings.ToLower(attr)]; len(v) > 0 {
		return v[0]
	}
	return nil
}

const (
	onlyBase = 0
	subtree  = 2
)

// search calls each for every object found, page after page.
func (l *ldapConn) search(base string, scope int, filter []byte, attrs []string, each func(*entry)) error {
	list := []byte{}
	for _, a := range attrs {
		list = append(list, berText(4, a)...)
	}
	op := ber(0x63, berText(4, base), berInt(10, scope), berInt(10, 0), berInt(2, 0), berInt(2, 0), []byte{1, 1, 0}, filter, ber(0x30, list))
	// permissions: send the owner and the rights, not the audit rules (they need an administrator)
	rights := ber(0x30, berText(4, "1.2.840.113556.1.4.801"), ber(4, ber(0x30, berInt(2, 5))))
	cookie := ""
	for {
		page := ber(0x30, berText(4, "1.2.840.113556.1.4.319"), ber(4, ber(0x30, berInt(2, ldapPage), berText(4, cookie))))
		if err := l.send(op, page, rights); err != nil {
			return err
		}
		for {
			answer, controls, err := l.next()
			if err != nil {
				return err
			}
			if answer[0] == 0x73 { // "look elsewhere": other parts of the forest
				continue
			}
			if answer[0] == 0x65 {
				if err := result(answer, 0x65); err != nil {
					return err
				}
				cookie = pageCookie(controls)
				break
			}
			e, err := readEntry(answer)
			if err != nil {
				return err
			}
			each(e)
		}
		if cookie == "" {
			return nil
		}
	}
}

func readEntry(op []byte) (*entry, error) {
	tag, body, _, err := cut(op)
	if err != nil || tag != 0x64 {
		return nil, errBER
	}
	_, dn, rest, err := cut(body)
	if err != nil {
		return nil, err
	}
	e := &entry{dn: string(dn), attrs: map[string][][]byte{}}
	_, list, _, err := cut(rest)
	for err == nil && len(list) > 0 {
		var one, name, values, v []byte
		if _, one, list, err = cut(list); err != nil {
			break
		}
		if _, name, values, err = cut(one); err != nil {
			break
		}
		if _, values, _, err = cut(values); err != nil {
			break
		}
		all := [][]byte{}
		for err == nil && len(values) > 0 {
			if _, v, values, err = cut(values); err == nil {
				all = append(all, v)
			}
		}
		e.attrs[strings.ToLower(string(name))] = all
	}
	return e, err
}

// pageCookie finds the "there is more" mark in the controls of an answer.
func pageCookie(b []byte) string {
	_, list, _, err := cut(b)
	for err == nil && len(list) > 0 {
		var one, oid, rest []byte
		if _, one, list, err = cut(list); err != nil {
			break
		}
		if _, oid, rest, err = cut(one); err != nil || string(oid) != "1.2.840.113556.1.4.319" {
			continue
		}
		var tag byte
		var v []byte
		for len(rest) > 0 { // an optional "critical" comes before the value
			if tag, v, rest, err = cut(rest); err != nil {
				return ""
			}
			if tag == 4 {
				if _, v, _, err = cut(v); err != nil {
					return ""
				}
				if _, _, v, err = cut(v); err != nil {
					return ""
				}
				_, v, _, _ = cut(v)
				return string(v)
			}
		}
	}
	return ""
}
