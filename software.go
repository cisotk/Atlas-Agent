package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	dpkgList = "/var/lib/dpkg/status"
	apkList  = "/lib/apk/db/installed"
	rpmTool  = "/usr/bin/rpm"
)

// softwareStamp changes when packages are installed or removed, so the list is
// only read again when needed.
func softwareStamp() string {
	for _, f := range []string{dpkgList, apkList, "/usr/lib/sysimage/rpm/rpmdb.sqlite", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages"} {
		if st, err := os.Stat(at(f)); err == nil {
			return st.ModTime().String()
		}
	}
	return ""
}

func readSoftware() *Software {
	s := &Software{Packages: []Package{}}
	switch {
	case exists(dpkgList):
		s.Manager, s.Packages = "dpkg", readDpkg()
	case exists(apkList):
		s.Manager, s.Packages = "apk", readApk()
	case exists(rpmTool):
		s.Manager, s.Packages = "rpm", readRPM()
	}
	slices.SortFunc(s.Packages, func(a, b Package) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version)) })
	return s
}

func exists(path string) bool { _, err := os.Stat(at(path)); return err == nil }

// readDpkg reads the list of Debian and Ubuntu.
func readDpkg() []Package {
	list, p, installed := []Package{}, Package{}, false
	end := func() {
		if installed && p.Name != "" {
			list = append(list, p)
		}
		p, installed = Package{}, false
	}
	_ = lines(dpkgList, func(l string) {
		if l == "" {
			end()
			return
		}
		k, v, _ := strings.Cut(l, ": ")
		switch k {
		case "Package":
			p.Name = v
		case "Status":
			installed = strings.HasSuffix(v, " installed")
		case "Version":
			p.Version = v
		case "Source": // "openssl", or "openssl (3.0.11-1)" when its version differs
			name, ver, ok := strings.Cut(v, " (")
			p.Source = name
			if ok {
				p.SourceVersion = strings.TrimSuffix(ver, ")")
			}
		}
	})
	end()
	return list
}

// readApk reads the list of Alpine.
func readApk() []Package {
	list, p := []Package{}, Package{}
	end := func() {
		if p.Name != "" {
			list = append(list, p)
		}
		p = Package{}
	}
	_ = lines(apkList, func(l string) {
		if l == "" {
			end()
			return
		}
		switch k, v, _ := strings.Cut(l, ":"); k {
		case "P":
			p.Name = v
		case "V":
			p.Version = v
		case "o":
			if v != p.Name {
				p.Source = v
			}
		}
	})
	end()
	return list
}

// readRPM reads the list of Red Hat, Rocky, Alma, SUSE... Their database has no
// simple format, so this is the only place where the agent runs a program:
// always this one, with these fixed words.
func readRPM() []Package {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, rpmTool, "-qa", "--queryformat", `%{NAME} %{EPOCHNUM} %{VERSION}-%{RELEASE}\n`)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		return []Package{}
	}
	return parseRPM(string(out))
}

func parseRPM(out string) []Package {
	list := []Package{}
	for l := range strings.Lines(out) {
		f := strings.Fields(l)
		if len(f) != 3 || f[0] == "gpg-pubkey" {
			continue
		}
		if f[1] != "0" {
			f[2] = f[1] + ":" + f[2]
		}
		list = append(list, Package{Name: f[0], Version: f[2]})
	}
	return list
}

// tlsPorts usually answer with a certificate. No other port is tried.
var tlsPorts = []int{443, 465, 636, 853, 990, 993, 995, 2376, 5671, 5986, 6443, 6697, 8006, 8443, 8883, 9443, 10250}

// readCertificates connects to this machine's own TLS ports to read when their
// certificate ends. Nothing leaves the machine.
func readCertificates(ports []Port) []CertExpiry {
	list, done := []CertExpiry{}, map[int]bool{}
	for _, p := range ports {
		if p.Protocol != "tcp" || done[p.Number] || !slices.Contains(tlsPorts, p.Number) {
			continue
		}
		done[p.Number] = true
		host := p.Address
		if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
			host = "127.0.0.1"
		}
		// the certificate is only read, never trusted: no check needed here
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second}, Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}} // #nosec G402
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(p.Number)))
		cancel()
		if err != nil {
			continue
		}
		if certs := c.(*tls.Conn).ConnectionState().PeerCertificates; len(certs) > 0 {
			x := certs[0]
			list = append(list, CertExpiry{Port: p.Number, Subject: x.Subject.CommonName, Names: x.DNSNames[:min(len(x.DNSNames), 20)], Issuer: cmp.Or(x.Issuer.CommonName, strings.Join(x.Issuer.Organization, " ")), Until: x.NotAfter.UTC()})
		}
		_ = c.Close()
	}
	return list
}
