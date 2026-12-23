package main

import (
	"cmp"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The directory section: who and what is in Active Directory, for Olympus. It is
// off unless "directory" is set in agent.conf. An ordinary account is enough: by
// default anybody in the company can read all of this, and so can an attacker.
//
// It never asks for a password, a password hash or a key. Descriptions are read
// here, to see whether somebody wrote a password in one, and never sent.

// A read of everything takes seconds in a small company and minutes in a large
// one. The next one waits 10 minutes, or 20 times as long as the last one took.
const (
	directoryEvery = 10 * time.Minute
	directoryRest  = 20
	directoryRetry = 5 * time.Minute
	signinsEvery   = 5 * time.Minute
	signinsSince   = 30 * time.Minute
)

type directoryReader struct {
	conf    DirectoryConfig
	mu      sync.Mutex
	busy    bool
	next    time.Time
	last    *Directory
	state   *DirectoryState
	signins *[]Signin
}

// start reads in the background: the rest of the agent goes on meanwhile.
func (d *directoryReader) start(now time.Time, all bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.busy || !all && now.Before(d.next) {
		return
	}
	d.busy = true
	if all {
		d.last = nil // or an old reading would go out as today's
	}
	go func() {
		d.read(all)
		d.mu.Lock()
		d.busy = false
		d.mu.Unlock()
	}()
}

func (d *directoryReader) running() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.busy
}

func (d *directoryReader) facts() (*Directory, *DirectoryState, *[]Signin) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.last, d.state, d.signins
}

func (d *directoryReader) read(all bool) {
	began := time.Now()
	l, server, err := d.conf.connect()
	if err != nil {
		d.done(nil, nil, &DirectoryState{Server: server, Problem: err.Error()}, time.Now().Add(signinsEvery))
		return
	}
	defer l.close()
	where, err := readRoot(l)
	if err != nil {
		d.done(nil, nil, &DirectoryState{Server: server, Problem: err.Error()}, time.Now().Add(signinsEvery))
		return
	}
	signins, err := readSignins(l, where.domain, began)
	if err != nil {
		log.Printf("directory: sign-ins: %v", err)
	}
	d.mu.Lock()
	due := all || d.last == nil || d.state == nil || !began.Before(d.state.next)
	state := DirectoryState{Server: server}
	if d.state != nil {
		state.next = d.state.next
	}
	d.mu.Unlock()
	if !due {
		d.done(nil, signins, &state, began.Add(signinsEvery))
		return
	}
	x, err := readDirectory(l, where)
	if err != nil {
		state.Problem, state.next = err.Error(), time.Now().Add(directoryRetry)
		d.done(nil, signins, &state, began.Add(signinsEvery))
		return
	}
	x.Reader = d.conf.account()
	took := time.Since(began)
	state.next = time.Now().Add(max(directoryEvery, directoryRest*took))
	log.Printf("directory: %d accounts, %d groups and %d rights read in %v", len(x.Accounts), len(x.Groups), len(x.Rights), took.Round(time.Millisecond))
	d.done(x, signins, &state, began.Add(signinsEvery))
}

func (d *directoryReader) done(x *Directory, s *[]Signin, state *DirectoryState, next time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if state.Problem != "" && (d.state == nil || d.state.Problem != state.Problem) {
		log.Printf("directory: %s: %s", state.Server, state.Problem)
	}
	if x != nil {
		d.last = x
	}
	if s != nil {
		d.signins = s
	}
	d.state, d.next = state, next
}

// account is the name of the reading account, without the domain.
func (c DirectoryConfig) account() string {
	n, _, _ := strings.Cut(c.User, "@")
	if _, after, ok := strings.Cut(n, `\`); ok {
		n = after
	}
	return n
}

// connect tries each server until one lets the account in.
func (c DirectoryConfig) connect() (l *ldapConn, server string, err error) {
	raw, err := os.ReadFile(c.PasswordFile)
	if err != nil {
		return nil, c.Servers[0], err
	}
	for _, server = range c.Servers {
		if l, err = dialLDAP(server, c.CA); err != nil {
			continue
		}
		if err = l.bind(c.User, strings.TrimRight(string(raw), "\r\n")); err == nil {
			return l, server, nil
		}
		l.close()
		if refused := (ldapError{}); errors.As(err, &refused) {
			break // the same password elsewhere would only lock the account
		}
	}
	return nil, server, err
}

// forest is where a directory keeps its parts.
type forest struct{ domain, config, schema, server string }

func readRoot(l *ldapConn) (r forest, err error) {
	err = l.search("", onlyBase, has("objectClass"), []string{"defaultNamingContext", "configurationNamingContext", "schemaNamingContext", "dnsHostName"}, func(e *entry) {
		r = forest{e.text("defaultNamingContext"), e.text("configurationNamingContext"), e.text("schemaNamingContext"), strings.ToLower(e.text("dnsHostName"))}
	})
	if err == nil && r.domain == "" {
		err = errors.New("this server isn't an Active Directory domain controller")
	}
	return r, err
}

// windowsTime counts from 1601, in tenths of a microsecond.
func windowsTime(t time.Time) string {
	return strconv.FormatInt((t.Unix()+11644473600)*10_000_000, 10)
}

func fromWindows(n int64) time.Time {
	if n <= 0 || n == 1<<63-1 {
		return time.Time{}
	}
	return time.Unix(n/10_000_000-11644473600, 0).UTC()
}

// day is enough to know how old something is, and doesn't change all day long.
func day(n int64) int {
	t := fromWindows(n)
	if t.IsZero() {
		return 0
	}
	return int(t.Unix() / 86400)
}

// readSignins finds accounts somebody just tried with a wrong password, and
// accounts used for one of their first times ever.
func readSignins(l *ldapConn, domain string, now time.Time) (*[]Signin, error) {
	since := windowsTime(now.Add(-signinsSince))
	out := []Signin{}
	err := l.search(domain, subtree, allOf(is("objectClass", "user"), not(is("objectClass", "computer")), anyOf(atLeast("badPasswordTime", since), allOf(atLeast("lastLogon", since), not(atLeast("logonCount", "6"))))),
		[]string{"sAMAccountName", "badPasswordTime", "badPwdCount", "lastLogon", "logonCount"}, func(e *entry) {
			s := Signin{Account: e.text("sAMAccountName")}
			if t := fromWindows(e.number("badPasswordTime")); now.Sub(t) <= signinsSince {
				s.Wrong, s.Tries = &t, int(e.number("badPwdCount"))
			}
			if t := fromWindows(e.number("lastLogon")); now.Sub(t) <= signinsSince && e.number("logonCount") < 6 {
				s.In = &t
			}
			if len(out) < 1000 && (s.Wrong != nil || s.In != nil) {
				out = append(out, s)
			}
		})
	slices.SortFunc(out, func(a, b Signin) int { return cmp.Compare(a.Account, b.Account) })
	return &out, err
}

// A password somebody left in a description.
var written = regexp.MustCompile(`(?i)(pass(word|wort|wd)?|pwd|mdp|mot de passe|kennwort|contrase\S+|clave|كلمة المرور)\s*[:=]\s*\S{4,}`)

// Marks of an account, one letter each. They come from userAccountControl.
var marks = []struct {
	bit    int64
	letter string
}{
	{0x2, "x"},       // disabled
	{0x20, "w"},      // may have no password
	{0x80, "r"},      // password stored so that it can be read back
	{0x2000, "C"},    // domain controller
	{0x4000000, "O"}, // read-only domain controller
	{0x10000, "n"},   // password never expires
	{0x40000, "s"},   // signs in with a smart card
	{0x80000, "t"},   // trusted for delegation: may act as anybody who signs in to it
	{0x100000, "c"},  // may not be acted for
	{0x200000, "d"},  // old DES encryption
	{0x400000, "a"},  // no pre-authentication: its password can be guessed offline
	{0x1000000, "y"}, // may act for anybody, without them signing in
}

func readDirectory(l *ldapConn, r forest) (*Directory, error) {
	d := &Directory{Domain: strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(r.domain, ",DC=", "."), "DC=", "")), Controller: r.server}
	prefix, laps := "", map[string]bool{}
	short := func(sid string) string {
		if v, ok := strings.CutPrefix(sid, prefix+"-"); ok && prefix != "" && !strings.Contains(v, "-") {
			return v
		}
		return sid
	}
	sid := func(b []byte) string { s, _ := sidText(b); return short(s) }

	// where the local passwords of computers are kept (LAPS): the identifier differs in each forest
	for _, name := range []string{"ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword"} {
		if err := l.search(r.schema, subtree, is("lDAPDisplayName", name), []string{"schemaIDGUID"}, func(e *entry) { laps[guidText(e.raw("schemaIDGUID"))] = true }); err != nil {
			return nil, err
		}
	}
	d.LAPS = len(laps) > 0

	// 1. the domain itself
	err := l.search(r.domain, onlyBase, has("objectClass"), []string{"objectSid", "nTSecurityDescriptor", "minPwdLength", "pwdHistoryLength", "maxPwdAge", "lockoutThreshold", "lockoutDuration", "pwdProperties", "msDS-Behavior-Version", "ms-DS-MachineAccountQuota", "gPLink"}, func(e *entry) {
		prefix, _ = sidText(e.raw("objectSid"))
		d.SID, d.Level = prefix, int(e.number("msDS-Behavior-Version"))
		p := e.number("pwdProperties")
		days := func(attr string, unit time.Duration) int {
			n := e.number(attr)
			if n == -1<<63 {
				return 0
			}
			return int(-n / int64(unit/100))
		}
		d.Policy = Policy{Length: int(e.number("minPwdLength")), History: int(e.number("pwdHistoryLength")), MaxAge: days("maxPwdAge", 24*time.Hour), LockAfter: int(e.number("lockoutThreshold")), LockFor: days("lockoutDuration", time.Minute), Complex: p&1 != 0, Reversible: p&16 != 0}
		d.Quota = int(e.number("ms-DS-MachineAccountQuota"))
		rights, _ := rightsOn(e.raw("nTSecurityDescriptor"), "domain", "unit", laps, short)
		d.Rights = append(d.Rights, rights...)
	})
	if err != nil {
		return nil, err
	}
	if prefix == "" {
		return nil, errors.New("the account may not read the domain")
	}

	// 2. units: they pass rights and group policies on to what is inside
	units, all := map[string]int{strings.ToLower(r.domain): 0}, []*entry{}
	err = l.search(r.domain, subtree, anyOf(is("objectClass", "organizationalUnit"), is("objectClass", "container"), is("objectClass", "builtinDomain"), is("objectClass", "domainDNS")), []string{"gPLink", "gPOptions", "nTSecurityDescriptor"}, func(e *entry) { all = append(all, e) })
	if err != nil {
		return nil, err
	}
	slices.SortFunc(all, func(a, b *entry) int { return cmp.Compare(len(a.dn), len(b.dn)) }) // from the top down
	for _, e := range all {
		dn := strings.ToLower(e.dn)
		if strings.HasSuffix(dn, ",cn=system,"+strings.ToLower(r.domain)) {
			continue
		}
		n, known := units[dn]
		if !known {
			n = len(d.Units)
			units[dn] = n
		}
		u := Unit{Name: dnName(e.dn), Parent: -1, Closed: e.number("gPOptions")&1 != 0}
		if p, ok := units[dnParent(e.dn)]; ok && n > 0 {
			u.Parent = p
		}
		if n > 0 {
			rights, closed := rightsOn(e.raw("nTSecurityDescriptor"), "unit:"+strconv.Itoa(n), "unit", laps, short)
			d.Rights, u.Alone = append(d.Rights, rights...), closed
		}
		for _, link := range strings.Split(e.text("gPLink"), "]") {
			at, opt, ok := strings.Cut(strings.ToLower(link), ";")
			i := strings.Index(at, "cn={")
			if !ok || i < 0 || opt == "1" || opt == "3" { // a link that is switched off
				continue
			}
			id, _, _ := strings.Cut(at[i+3:], ",")
			u.Policies = append(u.Policies, PolicyLink{ID: id, Forced: opt == "2"})
		}
		if n < len(d.Units) {
			d.Units[n] = u
		} else {
			d.Units = append(d.Units, u)
		}
	}

	// 3. groups
	groups, admins := map[string]string{}, []string{}
	err = l.search(r.domain, subtree, is("objectClass", "group"), []string{"objectSid", "sAMAccountName", "adminCount", "nTSecurityDescriptor"}, func(e *entry) {
		id := sid(e.raw("objectSid"))
		g := Group{ID: id, Name: e.text("sAMAccountName"), Unit: unitOf(units, e.dn)}
		rights, closed := rightsOn(e.raw("nTSecurityDescriptor"), id, "group", laps, short)
		d.Rights, g.Alone = append(d.Rights, rights...), closed
		groups[strings.ToLower(e.dn)] = id
		if e.number("adminCount") > 0 {
			g.Guarded = true
			admins = append(admins, e.dn)
		}
		d.Groups = append(d.Groups, g)
	})
	if err != nil {
		return nil, err
	}
	in := func(e *entry) (out []string) {
		for _, dn := range e.texts("memberOf") {
			if id := groups[strings.ToLower(dn)]; id != "" {
				out = append(out, id)
			}
		}
		slices.Sort(out)
		return
	}
	at := map[string]int{}
	for i, g := range d.Groups {
		at[g.ID] = i
	}
	if err = l.search(r.domain, subtree, allOf(is("objectClass", "group"), has("memberOf")), []string{"objectSid", "memberOf"}, func(e *entry) {
		if i, ok := at[sid(e.raw("objectSid"))]; ok {
			d.Groups[i].In = in(e)
		}
	}); err != nil {
		return nil, err
	}

	// 4. people, services and computers
	who := map[string]bool{}
	err = l.search(r.domain, subtree, is("objectClass", "user"), []string{"objectSid", "sAMAccountName", "userAccountControl", "primaryGroupID", "memberOf", "adminCount", "pwdLastSet", "lastLogonTimestamp", "servicePrincipalName", "description", "info", "comment",
		"msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-GroupMSAMembership", "msDS-SupportedEncryptionTypes", "sIDHistory", "operatingSystem", "operatingSystemVersion", "dNSHostName", "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime", "objectClass", "nTSecurityDescriptor"}, func(e *entry) {
		id, class := sid(e.raw("objectSid")), e.texts("objectClass")
		a := Account{ID: id, Name: e.text("sAMAccountName"), Unit: unitOf(units, e.dn), In: in(e), Set: day(e.number("pwdLastSet")), Seen: day(e.number("lastLogonTimestamp"))}
		if a.Name == "" {
			return
		}
		who[strings.ToLower(e.dn)] = true
		if g := e.text("primaryGroupID"); g != "" && !slices.Contains(a.In, g) {
			a.In = append(a.In, g)
		}
		uac := e.number("userAccountControl")
		for _, m := range marks {
			if uac&m.bit != 0 {
				a.Marks += m.letter
			}
		}
		mark := func(on bool, letter string) {
			if on {
				a.Marks += letter
			}
		}
		managed := slices.Contains(class, "msDS-GroupManagedServiceAccount") || slices.Contains(class, "msDS-ManagedServiceAccount")
		computer := slices.Contains(class, "computer") && !managed
		mark(e.number("adminCount") > 0, "m")
		mark(managed, "g")
		mark(len(e.texts("servicePrincipalName")) > 0, "k")
		mark(e.number("msDS-SupportedEncryptionTypes")&0x18 != 0, "q") // modern encryption
		mark(written.MatchString(e.text("description")+"\n"+e.text("info")+"\n"+e.text("comment")), "h")
		mark(e.text("ms-Mcs-AdmPwdExpirationTime")+e.text("msLAPS-PasswordExpirationTime") != "", "l")
		kind := "user"
		if computer {
			kind = "computer"
			a.Computer, a.System, a.Version, a.Host = true, e.text("operatingSystem"), e.text("operatingSystemVersion"), strings.ToLower(e.text("dNSHostName"))
		}
		for _, spn := range e.texts("msDS-AllowedToDelegateTo") {
			a.ActsOn = append(a.ActsOn, strings.ToLower(spn))
		}
		for _, h := range e.attrs["sidhistory"] {
			a.Was = append(a.Was, sid(h))
		}
		rights, closed := rightsOn(e.raw("nTSecurityDescriptor"), id, kind, laps, short)
		d.Rights, a.Alone = append(d.Rights, rights...), closed
		for attr, what := range map[string]string{"msDS-AllowedToActOnBehalfOfOtherIdentity": "acts", "msDS-GroupMSAMembership": "managed"} {
			_, list, _ := readACL(e.raw(attr), short)
			for _, x := range list {
				if !x.deny && !expected[x.who] {
					d.Rights = append(d.Rights, Right{From: x.who, To: id, What: what})
				}
			}
		}
		d.Accounts = append(d.Accounts, a)
	})
	if err != nil {
		return nil, err
	}

	// 5. names from elsewhere inside our groups: other domains, "Everyone"
	err = l.search(r.domain, subtree, allOf(is("objectClass", "foreignSecurityPrincipal"), has("memberOf")), []string{"objectSid", "memberOf"}, func(e *entry) {
		who[strings.ToLower(e.dn)] = true
		d.Others = append(d.Others, Other{ID: sid(e.raw("objectSid")), In: in(e)})
	})
	if err != nil {
		return nil, err
	}
	for _, dn := range admins { // members in another domain of the forest only show from this side
		if err := l.search(dn, onlyBase, has("objectClass"), []string{"member"}, func(e *entry) {
			for _, m := range e.texts("member") {
				if k := strings.ToLower(m); !who[k] && groups[k] == "" {
					d.Others = append(d.Others, Other{ID: "far:" + dnName(m), In: []string{groups[strings.ToLower(dn)]}})
				}
			}
		}); err != nil {
			return nil, err
		}
	}

	// 6. group policies, trusts, and what protects the administrators
	err = l.search(r.domain, subtree, is("objectClass", "groupPolicyContainer"), []string{"displayName", "nTSecurityDescriptor"}, func(e *entry) {
		id := strings.ToLower(dnName(e.dn))
		d.Policies = append(d.Policies, GroupPolicy{ID: id, Name: e.text("displayName")})
		rights, _ := rightsOn(e.raw("nTSecurityDescriptor"), "policy:"+id, "policy", laps, short)
		d.Rights = append(d.Rights, rights...)
	})
	if err != nil {
		return nil, err
	}
	err = l.search(r.domain, subtree, is("objectClass", "trustedDomain"), []string{"name", "trustDirection", "trustAttributes", "whenChanged"}, func(e *entry) {
		a := e.number("trustAttributes")
		d.Trusts = append(d.Trusts, Trust{Name: strings.ToLower(e.text("name")), Direction: int(e.number("trustDirection")), Filtered: a&4 != 0 || a&8 != 0 && a&0x40 == 0, Forest: a&8 != 0, Inside: a&0x20 != 0})
	})
	if err != nil {
		return nil, err
	}
	if err = l.search("CN=AdminSDHolder,CN=System,"+r.domain, onlyBase, has("objectClass"), []string{"nTSecurityDescriptor"}, func(e *entry) {
		rights, _ := rightsOn(e.raw("nTSecurityDescriptor"), "guard", "group", laps, short)
		d.Rights = append(d.Rights, rights...)
	}); err != nil {
		return nil, err
	}

	// 7. settings of the whole forest, and the company's own certificates
	optional := func(err error) error {
		if e := (ldapError{}); errors.As(err, &e) && (e.code == 32 || e.code == 50) {
			return nil
		}
		return err
	}
	if err = optional(l.search("CN=Directory Service,CN=Windows NT,CN=Services,"+r.config, onlyBase, has("objectClass"), []string{"dSHeuristics"}, func(e *entry) {
		h := e.text("dSHeuristics")
		d.Anonymous = len(h) >= 7 && h[6] == '2'
	})); err != nil {
		return nil, err
	}
	if err = optional(l.search("CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,"+r.config, onlyBase, has("objectClass"), []string{"msDS-EnabledFeatureBL"}, func(e *entry) { d.Recycle = e.text("msDS-EnabledFeatureBL") != "" })); err != nil {
		return nil, err
	}
	pki, offered := "CN=Public Key Services,CN=Services,"+r.config, map[string]bool{}
	if err = optional(l.search("CN=Enrollment Services,"+pki, subtree, is("objectClass", "pKIEnrollmentService"), []string{"displayName", "certificateTemplates"}, func(e *entry) {
		d.Authorities = append(d.Authorities, cmp.Or(e.text("displayName"), dnName(e.dn)))
		for _, t := range e.texts("certificateTemplates") {
			offered[strings.ToLower(t)] = true
		}
	})); err != nil {
		return nil, err
	}
	if err = optional(l.search("CN=Certificate Templates,"+pki, subtree, is("objectClass", "pKICertificateTemplate"), []string{"msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "msPKI-RA-Signature", "pKIExtendedKeyUsage", "nTSecurityDescriptor"}, func(e *entry) {
		name := dnName(e.dn)
		if !offered[strings.ToLower(name)] {
			return
		}
		use := e.texts("pKIExtendedKeyUsage")
		t := Template{Name: name, Free: e.number("msPKI-Certificate-Name-Flag")&1 != 0, Approved: e.number("msPKI-Enrollment-Flag")&2 != 0 || e.number("msPKI-RA-Signature") > 0, SignIn: len(use) == 0}
		for _, u := range use {
			switch u {
			case "1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4", "1.3.6.1.4.1.311.20.2.2", "2.5.29.37.0":
				t.SignIn = true
			case "1.3.6.1.4.1.311.20.2.1":
				t.ForOthers = true
			}
		}
		d.Templates = append(d.Templates, t)
		rights, _ := rightsOn(e.raw("nTSecurityDescriptor"), "template:"+name, "template", laps, short)
		d.Rights = append(d.Rights, rights...)
	})); err != nil {
		return nil, err
	}

	// 8. addresses of the domain controllers, to find them on the Atlas map
	for _, a := range d.Accounts {
		if strings.ContainsAny(a.Marks, "CO") && a.Host != "" && len(d.Controllers) < 50 {
			ips, _ := net.LookupHost(a.Host)
			slices.Sort(ips)
			d.Controllers = append(d.Controllers, Controller{Name: a.Host, Addresses: ips})
		}
	}
	d.sort()
	return d, nil
}

func unitOf(units map[string]int, dn string) int {
	if n, ok := units[dnParent(dn)]; ok {
		return n
	}
	return 0
}

// sort puts everything in the same order each time, so that only real changes are sent.
func (d *Directory) sort() {
	slices.SortFunc(d.Accounts, func(a, b Account) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(d.Groups, func(a, b Group) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(d.Rights, func(a, b Right) int {
		return cmp.Or(cmp.Compare(a.To, b.To), cmp.Compare(a.From, b.From), cmp.Compare(a.What, b.What), cmp.Compare(a.Class, b.Class))
	})
	d.Rights = slices.Compact(d.Rights)
	slices.SortFunc(d.Others, func(a, b Other) int { return cmp.Or(cmp.Compare(a.ID, b.ID), slices.Compare(a.In, b.In)) })
	slices.SortFunc(d.Policies, func(a, b GroupPolicy) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(d.Trusts, func(a, b Trust) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(d.Templates, func(a, b Template) int { return cmp.Compare(a.Name, b.Name) })
	slices.Sort(d.Authorities)
}

// checkDirectory says in one line whether the directory can be read.
func checkDirectory(c DirectoryConfig) error {
	l, server, err := c.connect()
	if err != nil {
		return fmt.Errorf("directory %s: %w", server, err)
	}
	defer l.close()
	r, err := readRoot(l)
	if err != nil {
		return fmt.Errorf("directory %s: %w", server, err)
	}
	fmt.Printf("%s answers, and lets %s read %s.\n", server, c.account(), r.domain)
	return nil
}
