package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fake makes the agent read testdata/root instead of this machine.
func fake(t *testing.T) {
	root = "testdata/root"
	t.Cleanup(func() { root = "/" })
}

func TestReadsTheMachine(t *testing.T) {
	fake(t)
	s := readSystem()
	if s.Hostname != "web-1" || s.OS != "debian" || s.Version != "12" || s.Cores != 2 || !s.Virtual || s.Memory != 4096<<10 || s.Booted.Unix() != 1700000000 {
		t.Errorf("system: %+v", s)
	}
	if got := readServices(); !slices.Equal(got, []string{"nginx", "ssh"}) {
		t.Errorf("services: %v", got)
	}
	if got := readContainers(); len(got) != 1 || got[0].ID != "abababababab" || got[0].Runtime != "docker" || got[0].Programs[0] != "postgres" {
		t.Errorf("containers: %+v", got)
	}
	if got := readRoutes(); !reflect.DeepEqual(got, []Route{{"0.0.0.0/0", "10.0.4.1", "eth0"}, {"10.0.4.0/24", "", "eth0"}}) {
		t.Errorf("routes: %+v", got)
	}
	if got := readNeighbours(&Network{}); len(got) != 1 || got[0].Address != "10.0.4.1" {
		t.Errorf("neighbours: %+v", got)
	}
	if k, v := kindOf("eth0.120"); k != "vlan" || v != 120 {
		t.Errorf("vlan: %s %d", k, v)
	}
	if k, _ := kindOf("eth0"); k != "physical" {
		t.Errorf("eth0: %s", k)
	}
}

func TestSoftware(t *testing.T) {
	fake(t)
	want := []Package{{"libssl3", "3.0.15-1~deb12u1", "openssl", ""}, {"openssh-server", "1:9.2p1-2+deb12u3", "openssh", "1:9.2p1-2"}}
	if got := readSoftware(); got.Manager != "dpkg" || !reflect.DeepEqual(got.Packages, want) {
		t.Errorf("dpkg: %+v", got)
	}
	if got := readApk(); !reflect.DeepEqual(got, []Package{{Name: "musl", Version: "1.2.5-r0"}, {Name: "libssl3", Version: "3.3.2-r0", Source: "openssl"}}) {
		t.Errorf("apk: %+v", got)
	}
	if got := parseRPM("bash 0 5.1.8-9.el9\nopenssl 1 3.0.7-28.el9_4\ngpg-pubkey 0 x-y\n"); !reflect.DeepEqual(got, []Package{{Name: "bash", Version: "5.1.8-9.el9"}, {Name: "openssl", Version: "1:3.0.7-28.el9_4"}}) {
		t.Errorf("rpm: %+v", got)
	}
}

func TestPortsAndLinks(t *testing.T) {
	fake(t)
	socks := readSockets()
	ports := readPorts(socks, map[string]string{"101": "nginx"})
	if len(ports) != 3 || ports[1].Number != 443 || ports[1].Program != "nginx" || ports[2].Address != "127.0.0.1" {
		t.Errorf("ports: %+v", ports)
	}
	l := newLinkLog()
	l.add(socks, nil)
	l.add(socks, map[string]string{"104": "nginx"})
	got := l.take()
	if want := []Link{{"in", "10.0.4.5", 443, "nginx"}, {"out", "10.0.4.21", 5432 + 0, ""}}; len(got.Seen) != 2 || got.Seen[0] != want[0] || got.Seen[1].Address != want[1].Address {
		t.Errorf("links: %+v", got.Seen)
	}
	if got.Visitors[443] != 1 {
		t.Errorf("visitors: %v", got.Visitors)
	}
	if b, _ := json.Marshal(got); strings.Contains(string(b), "8.8.8") {
		t.Error("a visitor's address is in the report")
	}
	if again := l.take(); len(again.Seen) != 0 {
		t.Error("links kept after they were taken")
	}
}

func TestConfig(t *testing.T) {
	write := func(s string) string {
		p := filepath.Join(t.TempDir(), "agent.conf")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	c, err := readConfig(write("# hello\napi = https://api.example.com/\nkey=abc\noff = links, software\n"))
	if err != nil || c.API != "https://api.example.com" || c.Key != "abc" || len(c.Off) != 2 || c.checkAPI() != nil {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{"off = everything", "nonsense", "run = rm"} {
		if _, err := readConfig(write(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for api, ok := range map[string]bool{"http://api.example.com": false, "http://127.0.0.1:8083": true, "ftp://x": false, "": false} {
		if got := (Config{API: api}).checkAPI() == nil; got != ok {
			t.Errorf("%q: %v", api, got)
		}
	}
}

// The whole conversation with CISOTK: join, report, only what changed, say
// the number back, send again, removed.
func TestConversation(t *testing.T) {
	fake(t)
	var mu sync.Mutex
	var reports []map[string]json.RawMessage
	var answers []string
	step := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		z, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var in struct {
			Key, Answer string
			Facts       map[string]json.RawMessage
		}
		_ = json.NewDecoder(z).Decode(&in)
		say := func(code int, a Answer) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": a})
		}
		if r.URL.Path == "/atlas/agent/join" {
			if in.Key != "k" {
				say(401, Answer{})
				return
			}
			say(200, Answer{Token: "tok"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			say(401, Answer{})
			return
		}
		if r.URL.Path == "/atlas/agent/report" {
			reports = append(reports, in.Facts)
			say(200, Answer{})
			return
		}
		step++
		if in.Answer != "" {
			answers = append(answers, in.Answer)
		}
		switch step {
		case 1:
			say(200, Answer{Ask: "42"})
		case 2:
			say(200, Answer{})
		default:
			say(410, Answer{})
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	if _, err := token(t.Context(), Config{API: srv.URL, Key: "wrong"}, dir); err == nil {
		t.Fatal("joined with a wrong key")
	}
	tok, err := token(t.Context(), Config{API: srv.URL, Key: "k"}, dir)
	if err != nil || tok != "tok" {
		t.Fatal(tok, err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "token")); st.Mode().Perm() != 0o600 {
		t.Error("other users can read the token")
	}
	a := &agent{client: newClient(srv.URL, tok), reader: newReader(Config{Off: []string{"software"}}), sent: map[string]string{}}
	a.reader.sample()
	a.reader.read(time.Now(), true)
	for range 2 {
		if err := a.report(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(reports) != 1 {
		t.Errorf("%d reports when nothing changed", len(reports))
	}
	if _, ok := reports[0]["software"]; ok {
		t.Error("a section that is off was sent")
	}
	*a.reader.last.Ports = nil
	if err := a.report(t.Context()); err != nil || len(reports) != 2 || len(reports[1]) != 1 {
		t.Errorf("after a change: %v %v", err, reports[1])
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	a.again = make(chan struct{}, 1)
	a.alive(ctx, cancel)
	if context.Cause(ctx) != errRemoved || !slices.Equal(answers, []string{"42"}) {
		t.Errorf("%v %v", context.Cause(ctx), answers)
	}
}

func TestNoRedirectWithToken(t *testing.T) {
	leak := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leak = true }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	if _, err := newClient(srv.URL, "tok").post(t.Context(), "/x", 1); err == nil || leak {
		t.Error("followed a redirect")
	}
}
