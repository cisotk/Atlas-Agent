// Command atlas-agent tells CISOTK Atlas what a Linux server is, what runs on
// it and what it talks to. It only reads. It takes no orders, opens no port and
// writes one file: its own token.
//
// Start with facts.go: it lists everything that can be sent.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"
)

var version = "dev" // set by the release build

func main() {
	conf := flag.String("config", "/etc/cisotk-atlas/agent.conf", "configuration file")
	state := flag.String("state", "/var/lib/cisotk-atlas", "folder for the token")
	show := flag.Bool("show", false, "print what would be sent, send nothing, stop")
	check := flag.Bool("check", false, "check that CISOTK answers, stop")
	ver := flag.Bool("version", false, "print the version, stop")
	flag.Parse()
	log.SetFlags(0) // the system journal adds the time

	if *ver {
		fmt.Println(version)
		return
	}
	c, err := readConfig(*conf)
	if *show {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Fatal(err)
		}
		showFacts(c)
		return
	}
	if err == nil {
		err = c.checkAPI()
	}
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	wait := 5 * time.Second
	tok, err := token(ctx, c, *state)
	for err != nil {
		if *check || errors.Is(err, errRefused) && c.Key != "" {
			log.Fatal(err)
		}
		log.Printf("%v. Trying again in %v.", err, wait)
		if !sleep(ctx, wait) {
			return
		}
		wait = min(2*wait, 10*time.Minute)
		tok, err = token(ctx, c, *state)
	}
	client := newClient(c.API, tok)
	if *check {
		if _, err := client.post(ctx, "/atlas/agent/alive", map[string]any{"check": true}); err != nil {
			log.Fatal(err)
		}
		fmt.Println("CISOTK answers, and knows this machine.")
		if len(c.Directory.Servers) > 0 {
			if err := checkDirectory(c.Directory); err != nil {
				log.Fatal(err)
			}
		}
		return
	}
	log.Printf("atlas-agent %s, reporting to %s", version, c.API)
	a := &agent{client: client, reader: newReader(c), sent: map[string]string{}}
	if err := a.run(ctx); err != nil {
		log.Print(err)
	}
}

func showFacts(c Config) {
	r := newReader(c)
	r.sample()
	r.read(time.Now(), true)
	if r.dir != nil {
		for r.dir.running() {
			time.Sleep(100 * time.Millisecond)
		}
	}
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	_ = e.Encode(r.facts())
}

// sleep waits, and tells whether to go on.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d + rand.N(d/4+1)): // spread out, so that a thousand agents don't call together
		return true
	}
}

// agent sends what the reader finds.
type agent struct {
	client *Client
	reader *reader
	sent   map[string]string // section: what CISOTK has
	again  chan struct{}
}

func (a *agent) run(ctx context.Context) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	a.again = make(chan struct{}, 1)
	go a.alive(ctx, cancel)

	tick := time.NewTicker(sampleEvery)
	defer tick.Stop()
	next := time.Now().Add(sampleEvery) // a first look at the connections before the first report
	wait := time.Minute
	a.reader.sample()
	for {
		select {
		case <-ctx.Done():
			if err := context.Cause(ctx); errors.Is(err, errRemoved) {
				return err
			}
			return nil
		case <-a.again:
			clear(a.sent)
			next = time.Now()
		case <-tick.C:
			a.reader.sample()
		}
		if time.Now().Before(next) {
			continue
		}
		a.reader.read(time.Now(), len(a.sent) == 0)
		if err := a.report(ctx); err != nil {
			log.Printf("report: %v. Trying again in %v.", err, wait)
			next, wait = time.Now().Add(wait), min(2*wait, 15*time.Minute)
			continue
		}
		next, wait = time.Now().Add(time.Minute), time.Minute
		if a.reader.dir != nil && a.reader.dir.running() {
			next = time.Now().Add(sampleEvery) // somebody may be waiting for it
		}
	}
}

// report sends the sections that changed since the last one CISOTK took.
func (a *agent) report(ctx context.Context) error {
	changed, now := map[string]json.RawMessage{}, map[string]string{}
	raw, err := json.Marshal(a.reader.facts())
	if err != nil {
		return err
	}
	all := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &all); err != nil {
		return err
	}
	for name, v := range all {
		if a.sent[name] != string(v) {
			changed[name], now[name] = v, string(v)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	_, err = a.client.post(ctx, "/atlas/agent/report", map[string]any{"version": version, "off": a.reader.off, "facts": changed})
	if err == nil {
		for k, v := range now {
			a.sent[k] = v
		}
	}
	return err
}

// alive tells CISOTK that the machine is up. CISOTK takes up to half a minute
// to answer: that is how "Check now" reaches the agent without an open port.
func (a *agent) alive(ctx context.Context, cancel context.CancelCauseFunc) {
	answer, wait := "", 5*time.Second
	for ctx.Err() == nil {
		r, err := a.client.post(ctx, "/atlas/agent/alive", map[string]any{"answer": answer})
		answer = ""
		if errors.Is(err, errRemoved) {
			cancel(err)
			return
		}
		if err != nil {
			if ctx.Err() == nil && wait > time.Minute {
				log.Printf("alive: %v. Trying again in %v.", err, wait)
			}
			sleep(ctx, wait)
			wait = min(2*wait, 5*time.Minute)
			continue
		}
		wait, answer = 5*time.Second, r.Ask
		if r.Again {
			select {
			case a.again <- struct{}{}:
			default:
			}
			sleep(ctx, wait)
		} else if answer == "" {
			sleep(ctx, time.Second) // never faster, whatever CISOTK answers
		}
	}
}

const (
	sampleEvery = 15 * time.Second
	linksEvery  = 5 * time.Minute
	systemEvery = 5 * time.Minute
	certsEvery  = 12 * time.Hour
)

// reader reads each section at its own pace and remembers the last reading.
type reader struct {
	off   []string
	last  Facts
	links *linkLog
	owner map[string]string
	socks []socket
	due   map[string]time.Time
	stamp string
	dir   *directoryReader // nil: no directory to read
}

func newReader(c Config) *reader {
	r := &reader{off: append([]string{}, c.Off...), links: newLinkLog(), due: map[string]time.Time{}}
	if len(c.Directory.Servers) > 0 {
		r.dir = &directoryReader{conf: c.Directory}
	}
	return r
}

func (r *reader) on(section string) bool { return !slices.Contains(r.off, section) }

// sample looks at the open connections. Often, because many last seconds.
func (r *reader) sample() {
	if !r.on("ports") && !r.on("links") {
		return
	}
	r.socks = readSockets()
	if r.on("links") {
		r.links.add(r.socks, r.owner)
	}
}

func (r *reader) read(now time.Time, all bool) {
	every := func(section string, d time.Duration) bool {
		if !r.on(section) || !all && now.Before(r.due[section]) {
			return false
		}
		r.due[section] = now.Add(d)
		return true
	}
	if r.on("ports") || r.on("links") {
		r.owner = programs()
	}
	if every("system", systemEvery) {
		r.last.System = readSystem()
	}
	if every("network", time.Minute) {
		r.last.Network = readNetwork()
	}
	if every("ports", time.Minute) {
		r.last.Ports = new(readPorts(r.socks, r.owner))
	}
	if every("links", linksEvery) {
		r.links.add(r.socks, r.owner)
		r.last.Links = r.links.take()
	}
	if every("neighbours", time.Minute) {
		r.last.Neighbours = new(readNeighbours(readNetwork()))
	}
	if every("services", time.Minute) {
		r.last.Services = new(readServices())
	}
	if every("containers", time.Minute) {
		r.last.Containers = new(readContainers())
	}
	if s := softwareStamp(); every("software", time.Minute) && (all || s != r.stamp) {
		r.stamp, r.last.Software = s, readSoftware()
	}
	if every("certificates", certsEvery) {
		r.last.Certificates = new(readCertificates(readPorts(r.socks, nil)))
	}
	if r.dir != nil {
		r.dir.start(now, all)
	}
}

func (r *reader) facts() Facts {
	f := r.last
	if r.dir != nil {
		if f.Directory, f.DirectoryState, f.Signins = r.dir.facts(); !r.on("signins") {
			f.Signins = nil
		}
	}
	return f
}
