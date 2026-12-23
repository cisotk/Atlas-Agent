package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Client talks to CISOTK. It makes three calls, all going out over HTTPS:
//
//	POST /atlas/agent/join    once: the join key against this machine's own token
//	POST /atlas/agent/report  the sections that changed
//	POST /atlas/agent/alive   "I'm here", every half minute
//
// CISOTK can only answer with the Answer below. There is no way to send the
// agent a command, a file, a path or an update.
type Client struct {
	api, token string
	http       *http.Client
}

// Answer is all that CISOTK can say.
type Answer struct {
	Token string `json:"token"` // to join: this machine's token
	Ask   string `json:"ask"`   // to alive: somebody pressed "Check now", say this number back
	Again bool   `json:"again"` // to alive: send every section again
}

var (
	errRemoved = errors.New("this machine was removed from CISOTK Atlas")
	errRefused = errors.New("CISOTK refused the key or token")
)

func newClient(api, token string) *Client {
	tr := http.DefaultTransport.(*http.Transport).Clone() // honours HTTPS_PROXY
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &Client{api: api, token: token, http: &http.Client{Transport: tr, Timeout: 90 * time.Second,
		// a redirect could carry the token elsewhere
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *Client) post(ctx context.Context, path string, in any) (Answer, error) {
	var a struct {
		Message string `json:"message"`
		Data    Answer `json:"data"`
	}
	var body bytes.Buffer
	z := gzip.NewWriter(&body)
	if err := json.NewEncoder(z).Encode(in); err != nil {
		return a.Data, err
	}
	if err := z.Close(); err != nil {
		return a.Data, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.api+path, &body)
	if err != nil {
		return a.Data, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "cisotk-atlas-agent/"+version)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return a.Data, err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	parsed := json.Unmarshal(raw, &a) == nil
	switch {
	case res.StatusCode == http.StatusOK && parsed:
		return a.Data, nil
	case res.StatusCode == http.StatusGone && parsed:
		return a.Data, errRemoved
	case res.StatusCode == http.StatusUnauthorized:
		return a.Data, errRefused
	}
	return a.Data, fmt.Errorf("CISOTK answered %d %s", res.StatusCode, a.Message)
}

// machineID recognises this machine if the agent is installed again. The real
// identifier never leaves: only a fingerprint of it does.
func machineID() string {
	id := text("/etc/machine-id")
	for _, i := range readNetwork().Interfaces { // copied virtual machines share the first one
		if i.Kind == "physical" && i.MAC != "" {
			id += i.MAC
			break
		}
	}
	h := sha256.Sum256([]byte("cisotk-atlas|" + id))
	return hex.EncodeToString(h[:16])
}

// token returns this machine's token, joining first when it has none.
func token(ctx context.Context, c Config, dir string) (string, error) {
	file := filepath.Join(dir, "token")
	if b, err := os.ReadFile(file); err == nil && len(b) > 0 {
		return strings.TrimSpace(string(b)), nil
	}
	if c.Key == "" {
		return "", errors.New("no join key: put the one from the Atlas page in agent.conf (key = ...)")
	}
	a, err := newClient(c.API, "").post(ctx, "/atlas/agent/join", map[string]string{"key": c.Key, "machine": machineID(), "hostname": text("/proc/sys/kernel/hostname"), "version": version})
	if err != nil {
		return "", fmt.Errorf("couldn't join: %w", err)
	}
	if a.Token == "" {
		return "", errors.New("couldn't join: CISOTK sent no token")
	}
	return a.Token, os.WriteFile(file, []byte(a.Token+"\n"), 0o600)
}
