package main

import (
	"encoding/binary"
	"encoding/hex"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func sidBytes(parts ...uint32) []byte {
	b := []byte{1, byte(len(parts)), 0, 0, 0, 0, 0, 5}
	for _, p := range parts {
		b = binary.LittleEndian.AppendUint32(b, p)
	}
	return b
}

func guidBytes(s string) []byte {
	b, _ := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	slices.Reverse(b[0:4])
	slices.Reverse(b[4:6])
	slices.Reverse(b[6:8])
	return b
}

func aceBytes(kind, flags byte, mask uint32, object, class string, who []byte) []byte {
	body := binary.LittleEndian.AppendUint32(nil, mask)
	if kind == 5 || kind == 6 {
		which, ids := uint32(0), []byte{}
		if object != "" {
			which |= 1
			ids = append(ids, guidBytes(object)...)
		}
		if class != "" {
			which |= 2
			ids = append(ids, guidBytes(class)...)
		}
		body = append(binary.LittleEndian.AppendUint32(body, which), ids...)
	}
	body = append(body, who...)
	return append(binary.LittleEndian.AppendUint16([]byte{kind, flags}, uint16(4+len(body))), body...)
}

func descriptor(control uint16, owner []byte, aces ...[]byte) []byte {
	le := binary.LittleEndian
	acl := []byte{}
	for _, a := range aces {
		acl = append(acl, a...)
	}
	b := le.AppendUint16([]byte{1, 0}, 0x8004|control)
	b = le.AppendUint32(b, 20)
	b = le.AppendUint32(b, 0)
	b = le.AppendUint32(b, 0)
	b = le.AppendUint32(b, uint32(20+len(owner)))
	b = append(b, owner...)
	b = le.AppendUint16(append(b, 4, 0), uint16(8+len(acl)))
	b = le.AppendUint16(b, uint16(len(aces)))
	return append(append(b, 0, 0), acl...)
}

var ours = []uint32{21, 1, 2, 3}

func domainSID(n uint32) []byte { return sidBytes(append(slices.Clone(ours), n)...) }

func shorten(s string) string { return strings.TrimPrefix(s, "S-1-5-21-1-2-3-") }

func TestRights(t *testing.T) {
	laps := map[string]bool{"11111111-2222-3333-4444-555555555555": true}
	admins, bob, desk := domainSID(512), domainSID(1100), domainSID(1200)
	for _, x := range []struct {
		name, kind string
		sd         []byte
		want       string
	}{
		{"administrators and the system are left out", "user", descriptor(0, admins, aceBytes(0, 0, everything, "", "", admins), aceBytes(0, 0, genericAll, "", "", sidBytes(18))), ""},
		{"the owner", "computer", descriptor(0, bob), "1100:owner"},
		{"full control, by either name", "group", descriptor(0, admins, aceBytes(0, 0, everything, "", "", bob), aceBytes(0, 0, genericAll, "", "", desk)), "1100:all 1200:all"},
		{"one right each", "user", descriptor(0, admins, aceBytes(5, 0, mayExtended, idPassword, "", desk), aceBytes(5, 0, mayWrite, idKeys, "", bob), aceBytes(0, 0, mayPermit|mayOwn, "", "", bob)), "1200:password 1100:keys 1100:permit 1100:own"},
		{"changing one's own password is no power", "user", descriptor(0, admins, aceBytes(5, 0, mayExtended, "ab721a53-1e2f-11d0-9819-00aa0040529b", "", sidBytes(11))), ""},
		{"reading is no power", "group", descriptor(0, admins, aceBytes(0, 0, 0x20094, "", "", bob)), ""},
		{"members", "group", descriptor(0, admins, aceBytes(5, 0, mayWrite, idMember, "", bob), aceBytes(5, 0, mayAdd, idMember, "", desk)), "1100:member 1200:join"},
		{"what comes from above is read there", "user", descriptor(0, admins, aceBytes(0, inherited, everything, "", "", bob)), ""},
		{"a refusal first", "user", descriptor(0, admins, aceBytes(1, 0, everything, "", "", bob), aceBytes(5, 0, mayExtended, idPassword, "", bob)), ""},
		{"local passwords", "computer", descriptor(0, admins, aceBytes(5, 0, mayExtended|mayRead, "11111111-2222-3333-4444-555555555555", "", desk)), "1200:laps"},
		{"certificates", "template", descriptor(0, admins, aceBytes(5, 0, mayExtended, idEnroll, "", domainSID(513))), "513:enroll"},
	} {
		got := []string{}
		list, _ := rightsOn(x.sd, "1000", x.kind, laps, shorten)
		for _, r := range list {
			got = append(got, r.From+":"+r.What)
		}
		if strings.Join(got, " ") != x.want {
			t.Errorf("%s: %v, want %s", x.name, got, x.want)
		}
	}

	// a unit: for itself, and for the people inside
	list, closed := rightsOn(descriptor(0x1000, admins, aceBytes(5, inherits|belowOnly, mayExtended, idPassword, idUser, desk), aceBytes(5, 0, mayWrite, idPolicies, "", bob)), "unit:3", "unit", laps, shorten)
	if !closed || !slices.Equal(list, []Right{{"1200", "unit:3", "password", "user"}, {"1100", "unit:3", "policy", ""}}) {
		t.Errorf("unit: %+v %v", list, closed)
	}
	// copying the directory takes both halves of the right
	half, both := aceBytes(5, 0, mayExtended, idCopy, "", bob), aceBytes(5, 0, mayExtended, idCopyAll, "", bob)
	if l, _ := rightsOn(descriptor(0, admins, half), "domain", "unit", laps, shorten); len(l) != 0 {
		t.Errorf("half a right: %+v", l)
	}
	if l, _ := rightsOn(descriptor(0, admins, half, both), "domain", "unit", laps, shorten); len(l) != 1 || l[0].What != "copy" {
		t.Errorf("copy: %+v", l)
	}
}

// A server can send anything: nothing it sends may stop the agent.
func TestGarbage(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	good := descriptor(0, domainSID(1), aceBytes(5, 0, mayExtended, idPassword, idUser, domainSID(2)))
	for range 200000 {
		b := slices.Clone(good)
		for range 1 + r.IntN(6) {
			b[r.IntN(len(b))] = byte(r.Uint32())
		}
		b = b[:r.IntN(len(b)+1)]
		rightsOn(b, "x", "user", nil, shorten)
		if e, err := readEntry(b); err == nil && e == nil {
			t.Fatal("no entry and no error")
		}
		_ = pageCookie(b)
		_ = result(b, 0x61)
		dnName(string(b))
		dnParent(string(b))
	}
}

func TestSmallThings(t *testing.T) {
	if n := dnName(`CN=Durand\, Paul,OU=Staff,DC=corp`); n != "Durand, Paul" {
		t.Error(n)
	}
	if n := dnParent(`CN=Durand\, Paul,OU=Staff,DC=corp`); n != "ou=staff,dc=corp" {
		t.Error(n)
	}
	for text, want := range map[string]bool{"Compte Veeam mdp: Azerty2017": true, "Password = Welcome1": true, "Kennwort: geheim99": true, "Resets the password of kiosks": false, "password policy: see wiki": false, "pass: x": false} {
		if written.MatchString(text) != want {
			t.Errorf("%q: %v", text, !want)
		}
	}
	if day(0) != 0 || day(1<<63-1) != 0 || day(133485408000000000) != 19723 { // never, never, 1 January 2024
		t.Errorf("days: %d", day(133485408000000000))
	}
	for n, want := range map[int]string{0: "020100", 127: "02017f", 128: "02020080", 500: "020201f4"} {
		if got := hex.EncodeToString(berInt(2, n)); got != want {
			t.Errorf("%d: %s", n, got)
		}
	}
	for _, n := range []int{5, 200, 70000} {
		tag, body, rest, err := cut(append(ber(4, make([]byte, n)), 9))
		if tag != 4 || len(body) != n || len(rest) != 1 || err != nil {
			t.Errorf("%d: %d %d %v", n, len(body), len(rest), err)
		}
	}
}

// The README promises that the agent can't write to a directory.
func TestTheClientCannotWrite(t *testing.T) {
	b, err := os.ReadFile("ldap.go")
	if err != nil {
		t.Fatal(err)
	}
	// modify 0x66, add 0x68, delete 0x4a, rename 0x6c
	if m := regexp.MustCompile(`(?i)0x(66|68|4a|6c)\b`).Find(b); m != nil {
		t.Errorf("ldap.go has the tag %s of a writing message", m)
	}
}

// No TLS, no password: a server that refuses TLS never sees one.
func TestNoPasswordWithoutTLS(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	heard := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		_ = c.Close()
		heard <- string(b[:n])
	}()
	pw := filepath.Join(t.TempDir(), "pw")
	_ = os.WriteFile(pw, []byte("very-secret\n"), 0o600)
	c := DirectoryConfig{Servers: []string{l.Addr().String()}, User: "a@b.c", PasswordFile: pw}
	if _, _, err := c.connect(); err == nil {
		t.Fatal("signed in without TLS")
	}
	if s := <-heard; strings.Contains(s, "very-secret") {
		t.Error("the password was sent in clear")
	}
}

func TestDirectorySettings(t *testing.T) {
	f := filepath.Join(t.TempDir(), "c")
	_ = os.WriteFile(f, []byte("directory = dc1.corp.fr, dc2.corp.fr\ndirectory_user = CORP\\cisotk\ndirectory_password_file = /x\n"), 0o600)
	c, err := readConfig(f)
	if err != nil || len(c.Directory.Servers) != 2 || c.Directory.account() != "cisotk" {
		t.Errorf("%+v %v", c, err)
	}
	_ = os.WriteFile(f, []byte("directory = dc1.corp.fr\n"), 0o600)
	if _, err := readConfig(f); err == nil {
		t.Error("a directory without an account")
	}
}
