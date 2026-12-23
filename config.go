package main

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
)

// Config is /etc/cisotk-atlas/agent.conf: "name = value" lines, # for comments.
type Config struct {
	API string   // where to report
	Key string   // the key that lets this machine join, only used once
	Off []string // sections never read nor sent

	Directory DirectoryConfig
}

// DirectoryConfig is how to read Active Directory. No Servers: it isn't read.
type DirectoryConfig struct {
	Servers      []string // domain controllers, the first that answers is used
	User         string   // an ordinary account: name@corp.example.com
	PasswordFile string
	CA           string // the company's own certificate authority, if this machine doesn't know it
}

func readConfig(path string) (Config, error) {
	var c Config
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for n := 1; s.Scan(); n++ {
		l := strings.TrimSpace(s.Text())
		if l == "" || l[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case !ok:
			return c, fmt.Errorf("%s line %d: expected name = value", path, n)
		case k == "api":
			c.API = strings.TrimRight(v, "/")
		case k == "key":
			c.Key = v
		case k == "directory":
			c.Directory.Servers = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
		case k == "directory_user":
			c.Directory.User = v
		case k == "directory_password_file":
			c.Directory.PasswordFile = v
		case k == "directory_ca":
			c.Directory.CA = v
		case k == "off":
			for name := range strings.FieldsFuncSeq(v, func(r rune) bool { return r == ',' || r == ' ' }) {
				if !slices.Contains(sections, name) {
					return c, fmt.Errorf("%s line %d: %q isn't a section (%s)", path, n, name, strings.Join(sections, ", "))
				}
				c.Off = append(c.Off, name)
			}
		default:
			return c, fmt.Errorf("%s line %d: unknown name %q", path, n, k)
		}
	}
	if len(c.Directory.Servers) > 0 && (c.Directory.User == "" || c.Directory.PasswordFile == "") {
		return c, fmt.Errorf("%s: directory needs directory_user and directory_password_file too", path)
	}
	return c, s.Err()
}

// checkAPI accepts https only. Plain http is for tests on the same machine.
func (c Config) checkAPI() error {
	u, err := url.Parse(c.API)
	if err != nil || u.Host == "" {
		return fmt.Errorf("api: %q isn't an address", c.API)
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && ip != nil && ip.IsLoopback() {
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("api: %q must start with https://", c.API)
	}
	return nil
}
