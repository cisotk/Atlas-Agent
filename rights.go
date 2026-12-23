package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// Windows keeps "who may do what" on every object of the directory. This file
// reads that list and keeps only the rights that let somebody take the object
// over. Reading rights, and rights of the system itself, are left out.

const (
	mayAdd       = 0x8 // "add yourself"
	mayRead      = 0x10
	mayWrite     = 0x20
	mayExtended  = 0x100
	mayPermit    = 0x40000 // change the permissions
	mayOwn       = 0x80000 // become the owner
	everything   = 0xf01ff
	genericAll   = 0x10000000
	genericWrite = 0x40000000

	inherits  = 0x2  // goes down to what is inside
	belowOnly = 0x8  // only for what is inside
	inherited = 0x10 // comes from above: read there
)

// Identifiers of rights and attributes, the same in every directory.
const (
	idPassword = "00299570-246d-11d0-a768-00aa006e0529" // reset the password
	idMember   = "bf9679c0-0de6-11d0-a285-00aa003049e2"
	idActFor   = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
	idKeys     = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
	idSPN      = "f3a64788-5306-11d1-a9c5-0000f80367c1"
	idPolicies = "f30e3bbe-9ff0-11d1-b603-0000f80367c1"
	idCopy     = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" // copy the directory
	idCopyAll  = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2" // with the passwords
	idEnroll   = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
	idEnroll2  = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"

	idUser     = "bf967aba-0de6-11d0-a285-00aa003049e2"
	idComputer = "bf967a86-0de6-11d0-a285-00aa003049e2"
	idGroup    = "bf967a9c-0de6-11d0-a285-00aa003049e2"
)

// Already all-powerful, the object itself, or a group Windows puts on every
// object (548, Account Operators): saying so each time would only make noise.
var expected = map[string]bool{"S-1-5-32-548": true, "512": true, "516": true, "518": true, "519": true, "S-1-5-18": true, "S-1-5-9": true, "S-1-5-10": true, "S-1-3-0": true, "S-1-3-4": true, "S-1-5-32-544": true}

type ace struct {
	deny   bool
	flags  byte
	mask   uint32
	object string // the attribute or right it is about, "" for all
	class  string // the kind of object it goes down to, "" for all
	who    string
}

// sidText writes a security identifier: S-1-5-21-…-1104.
func sidText(b []byte) (string, int) {
	if len(b) < 8 || len(b) < 8+4*int(b[1]) {
		return "", 0
	}
	var top uint64
	for _, x := range b[2:8] {
		top = top<<8 | uint64(x)
	}
	s := fmt.Sprintf("S-%d-%d", b[0], top)
	for i := range int(b[1]) {
		s += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[8+4*i:])), 10)
	}
	return s, 8 + 4*int(b[1])
}

func guidText(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	le := binary.LittleEndian
	return fmt.Sprintf("%08x-%04x-%04x-%s-%s", le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]), hex.EncodeToString(b[8:10]), hex.EncodeToString(b[10:16]))
}

// readACL reads a security descriptor. closed: the object takes nothing from above.
func readACL(b []byte, short func(string) string) (owner string, list []ace, closed bool) {
	if len(b) < 20 {
		return
	}
	le := binary.LittleEndian
	closed = le.Uint16(b[2:])&0x1000 != 0
	if at := int(le.Uint32(b[4:])); at >= 20 && at < len(b) {
		s, _ := sidText(b[at:])
		owner = short(s)
	}
	at := int(le.Uint32(b[16:]))
	if at < 20 || at+8 > len(b) {
		return
	}
	n := int(le.Uint16(b[at+4:]))
	for at += 8; n > 0 && at+8 <= len(b); n-- {
		size := int(le.Uint16(b[at+2:]))
		if size < 8 || at+size > len(b) {
			return
		}
		x, body := b[at:at+size], b[at+8:at+size]
		at += size
		a := ace{deny: x[0] == 1 || x[0] == 6, flags: x[1], mask: le.Uint32(x[4:])}
		switch x[0] {
		case 0, 1:
		case 5, 6: // about one attribute, or for one kind of object
			if len(body) < 4 {
				continue
			}
			which := le.Uint32(body)
			body = body[4:]
			if which&1 != 0 {
				a.object = guidText(body)
				body = body[min(16, len(body)):]
			}
			if which&2 != 0 {
				a.class = guidText(body)
				body = body[min(16, len(body)):]
			}
		default: // audit and conditions
			continue
		}
		s, _ := sidText(body)
		if a.who = short(s); s != "" {
			list = append(list, a)
		}
	}
	return
}

// What a right lets somebody do with an object:
//
//	all       everything            password  give a user a new password
//	permit    change who may        member    add somebody to a group
//	own       become the owner      join      add oneself to a group
//	owner     is the owner          act       sign in to a computer as anybody
//	write     change any attribute  keys      add a key to sign in with
//	policy    link a group policy   spn       make a password guessable
//	copy      copy every password   laps      read a computer's local password
//	enroll    get a certificate     managed   read a managed account's password
func (a ace) kinds(kind string, laps map[string]bool) []string {
	m, all := a.mask, a.object == ""
	switch {
	case m&genericAll != 0 || m&everything == everything && all:
		return []string{"all"}
	}
	out := []string{}
	if m&mayPermit != 0 {
		out = append(out, "permit")
	}
	if m&mayOwn != 0 {
		out = append(out, "own")
	}
	if m&genericWrite != 0 || m&mayWrite != 0 && all {
		return append(out, "write")
	}
	attr := func(id string) bool { return m&mayWrite != 0 && a.object == id }
	right := func(id string) bool { return m&mayExtended != 0 && (all || a.object == id) }
	switch kind {
	case "user":
		if right(idPassword) {
			out = append(out, "password")
		}
		if attr(idKeys) {
			out = append(out, "keys")
		}
		if attr(idSPN) {
			out = append(out, "spn")
		}
	case "group":
		if attr(idMember) {
			out = append(out, "member")
		} else if m&mayAdd != 0 && (all || a.object == idMember) {
			out = append(out, "join")
		}
	case "computer":
		if attr(idActFor) {
			out = append(out, "act")
		}
		if attr(idKeys) {
			out = append(out, "keys")
		}
		if m&mayExtended != 0 && (all || laps[a.object]) {
			out = append(out, "laps")
		}
	case "unit":
		if attr(idPolicies) {
			out = append(out, "policy")
		}
	case "template":
		if right(idEnroll) || right(idEnroll2) {
			out = append(out, "enroll")
		}
	}
	return out
}

// rightsOn lists who can take an object over. For what a unit passes down, see
// rightsBelow.
func rightsOn(b []byte, to, kind string, laps map[string]bool, short func(string) string) (out []Right, closed bool) {
	owner, list, closed := readACL(b, short)
	seen := map[string]bool{}
	add := func(who, what, class string) {
		if k := who + what + class; !expected[who] && !seen[k] && who != to {
			seen[k] = true
			out = append(out, Right{From: who, To: to, What: what, Class: class})
		}
	}
	if owner != "" {
		add(owner, "owner", "")
	}
	copies := map[string]int{}
	for i, a := range list {
		if a.deny || a.flags&inherited != 0 || a.denied(list[:i]) {
			continue
		}
		if a.flags&belowOnly == 0 {
			for _, k := range a.kinds(kind, laps) {
				add(a.who, k, "")
			}
			if to == "domain" && a.mask&mayExtended != 0 {
				switch a.object {
				case "":
					copies[a.who] |= 3
				case idCopy:
					copies[a.who] |= 1
				case idCopyAll:
					copies[a.who] |= 2
				}
				if copies[a.who] == 3 {
					add(a.who, "copy", "")
				}
			}
		}
		if kind == "unit" && a.flags&inherits != 0 {
			for _, c := range []struct{ name, id string }{{"user", idUser}, {"group", idGroup}, {"computer", idComputer}} {
				if a.class == "" || a.class == c.id {
					for _, k := range a.kinds(c.name, laps) {
						add(a.who, k, c.name)
					}
				}
			}
		}
	}
	return out, closed
}

// denied tells whether an earlier refusal for the same name covers this right.
func (a ace) denied(before []ace) bool {
	for _, d := range before {
		if d.deny && d.who == a.who && d.mask&a.mask == a.mask && (d.object == "" || d.object == a.object) && (d.class == "" || d.class == a.class) {
			return true
		}
	}
	return false
}

// dnCut is where the name of an object ends and the place it is in begins.
func dnCut(dn string) int {
	for i := 0; i < len(dn); i++ {
		if dn[i] == '\\' {
			i++
		} else if dn[i] == ',' {
			return i
		}
	}
	return len(dn)
}

func dnParent(dn string) string { return strings.ToLower(strings.TrimPrefix(dn[dnCut(dn):], ",")) }

func dnName(dn string) string {
	_, v, _ := strings.Cut(dn[:dnCut(dn)], "=")
	return strings.ReplaceAll(v, "\\", "")
}
