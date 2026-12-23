package main

import (
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func readNetwork() *Network {
	n := &Network{Interfaces: []Interface{}, Routes: readRoutes(), DNS: []string{}}
	cards, _ := net.Interfaces()
	for _, c := range cards {
		if c.Flags&net.FlagLoopback != 0 || strings.HasPrefix(c.Name, "veth") {
			continue // veth: one end of a container's cable, it comes and goes
		}
		i := Interface{Name: c.Name, MAC: c.HardwareAddr.String(), Addresses: []string{}, Up: c.Flags&net.FlagUp != 0}
		i.Kind, i.VLAN = kindOf(c.Name)
		addrs, _ := c.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLinkLocalUnicast() {
				i.Addresses = append(i.Addresses, p.String())
			}
		}
		if i.Kind == "virtual" && len(i.Addresses) == 0 {
			continue // unused
		}
		slices.Sort(i.Addresses)
		n.Interfaces = append(n.Interfaces, i)
	}
	slices.SortFunc(n.Interfaces, func(a, b Interface) int { return cmp.Compare(a.Name, b.Name) })
	_ = lines("/etc/resolv.conf", func(l string) {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "nameserver" {
			n.DNS = append(n.DNS, f[1])
		}
	})
	return n
}

// kindOf reads what a network card is from /sys/class/net.
func kindOf(name string) (kind string, vlan int) {
	dir := "/sys/class/net/" + name
	has := func(p string) bool { _, err := os.Stat(at(dir + "/" + p)); return err == nil }
	if strings.Contains(text(dir+"/uevent"), "DEVTYPE=vlan") {
		if _, id, ok := strings.Cut(name, "."); ok {
			vlan, _ = strconv.Atoi(id)
		} else if id, ok := strings.CutPrefix(name, "vlan"); ok {
			vlan, _ = strconv.Atoi(id)
		}
		return "vlan", vlan
	}
	switch {
	case has("bonding"):
		return "bond", 0
	case has("bridge"):
		return "bridge", 0
	case has("device"):
		return "physical", 0
	}
	return "virtual", 0
}

// readRoutes reads the IPv4 routing table.
func readRoutes() []Route {
	list := []Route{}
	_ = lines("/proc/net/route", func(l string) {
		f := strings.Fields(l)
		if len(f) < 8 || f[0] == "Iface" || f[0] == "lo" || strings.HasPrefix(f[0], "veth") {
			return
		}
		to, mask, via := hexIPv4(f[1]), hexIPv4(f[7]), hexIPv4(f[2])
		m := mask.As4()
		ones, _ := net.IPMask(m[:]).Size()
		r := Route{To: netip.PrefixFrom(to, ones).String(), Interface: f[0]}
		if !via.IsUnspecified() {
			r.Via = via.String()
		}
		list = append(list, r)
	})
	slices.SortFunc(list, func(a, b Route) int {
		return cmp.Or(cmp.Compare(a.To, b.To), cmp.Compare(a.Interface, b.Interface), cmp.Compare(a.Via, b.Via))
	})
	return list
}

// readNeighbours reads the machines the system already met on its networks.
// Internet addresses can show up in that table too: they are left out.
func readNeighbours(own *Network) []Neighbour {
	list := []Neighbour{}
	mine := func(s string) bool {
		a, err := netip.ParseAddr(s)
		if err != nil || private(a) {
			return err == nil
		}
		for _, i := range own.Interfaces {
			for _, n := range i.Addresses {
				if p, err := netip.ParsePrefix(n); err == nil && p.Contains(a) {
					return true
				}
			}
		}
		return false
	}
	_ = lines("/proc/net/arp", func(l string) {
		f := strings.Fields(l)
		if len(f) < 6 || f[0] == "IP" || f[3] == "00:00:00:00:00:00" || !mine(f[0]) {
			return
		}
		list = append(list, Neighbour{Address: f[0], MAC: f[3], Interface: f[5]})
	})
	slices.SortFunc(list, func(a, b Neighbour) int { return cmp.Compare(a.Address, b.Address) })
	return list
}

// socket is a line of /proc/net/tcp or udp.
type socket struct {
	proto         string
	local, remote netip.AddrPort
	listening     bool
	inode         string
}

// States of /proc/net/tcp that mean "these two talk, or did a moment ago".
var talking = []string{"01", "04", "05", "06", "08", "09", "0B"}

func readSockets() []socket {
	var list []socket
	for _, file := range []string{"tcp", "tcp6", "udp", "udp6"} {
		proto := strings.TrimSuffix(file, "6")
		_ = lines("/proc/net/"+file, func(l string) {
			f := strings.Fields(l)
			if len(f) < 10 || f[0] == "sl" {
				return
			}
			s := socket{proto: proto, local: hexAddrPort(f[1]), remote: hexAddrPort(f[2]), inode: f[9]}
			if proto == "tcp" {
				s.listening = f[3] == "0A"
				if !s.listening && !slices.Contains(talking, f[3]) {
					return
				}
			} else if s.listening = f[3] == "07"; !s.listening {
				return
			}
			list = append(list, s)
		})
	}
	return list
}

// programs tells which program holds each socket. Without extra rights the
// system only answers for the agent's own processes: see README, "Program names".
func programs() map[string]string {
	owner := map[string]string{}
	fds, _ := filepath.Glob(at("/proc/[0-9]*/fd/[0-9]*"))
	for _, fd := range fds {
		link, err := os.Readlink(fd)
		if err != nil {
			continue
		}
		if inode, ok := strings.CutPrefix(link, "socket:["); ok {
			if name, err := os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(fd)), "comm")); err == nil {
				owner[strings.TrimSuffix(inode, "]")] = strings.TrimSpace(string(name))
			}
		}
	}
	return owner
}

func readPorts(socks []socket, owner map[string]string) []Port {
	list, seen := []Port{}, map[Port]bool{}
	for _, s := range socks {
		// UDP ports above 32767 are answers on their way, not services
		if !s.listening || s.proto == "udp" && s.local.Port() > 32767 {
			continue
		}
		p := Port{Protocol: s.proto, Number: int(s.local.Port()), Address: s.local.Addr().Unmap().String(), Program: owner[s.inode]}
		if !seen[p] {
			seen[p] = true
			list = append(list, p)
		}
	}
	slices.SortFunc(list, func(a, b Port) int {
		return cmp.Or(cmp.Compare(a.Number, b.Number), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Address, b.Address))
	})
	return list
}

// linkLog collects the connections between two reports.
type linkLog struct {
	seen     map[Link]bool
	visitors map[int]map[netip.Addr]bool
}

const maxLinks = 2000

func newLinkLog() *linkLog {
	return &linkLog{seen: map[Link]bool{}, visitors: map[int]map[netip.Addr]bool{}}
}

func (l *linkLog) add(socks []socket, owner map[string]string) {
	open := map[uint16]bool{}
	for _, s := range socks {
		if s.proto == "tcp" && s.listening {
			open[s.local.Port()] = true
		}
	}
	for _, s := range socks {
		peer := s.remote.Addr().Unmap()
		if s.proto != "tcp" || s.listening || !peer.IsValid() || peer.IsLoopback() || peer.IsUnspecified() || len(l.seen) >= maxLinks {
			continue
		}
		if !open[s.local.Port()] {
			l.seen[Link{Direction: "out", Address: peer.String(), Port: int(s.remote.Port()), Program: owner[s.inode]}] = true
			continue
		}
		port := int(s.local.Port())
		if private(peer) {
			l.seen[Link{Direction: "in", Address: peer.String(), Port: port, Program: owner[s.inode]}] = true
			continue
		}
		if l.visitors[port] == nil {
			l.visitors[port] = map[netip.Addr]bool{}
		}
		if len(l.visitors[port]) < 10000 {
			l.visitors[port][peer] = true
		}
	}
}

// take returns what was collected and starts again.
func (l *linkLog) take() *Links {
	out := &Links{Seen: []Link{}, Visitors: map[int]int{}}
	named := map[Link]bool{} // the same link without its program's name
	for k := range l.seen {
		if k.Program != "" {
			k.Program = ""
			named[k] = true
		}
	}
	for k := range l.seen {
		if k.Program != "" || !named[k] {
			out.Seen = append(out.Seen, k)
		}
	}
	slices.SortFunc(out.Seen, func(a, b Link) int {
		return cmp.Or(cmp.Compare(a.Direction, b.Direction), cmp.Compare(a.Address, b.Address), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Program, b.Program))
	})
	for port, who := range l.visitors {
		out.Visitors[port] = len(who)
	}
	*l = *newLinkLog()
	return out
}

var carrier = netip.MustParsePrefix("100.64.0.0/10") // private too: used by providers and VPNs

func private(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLinkLocalUnicast() || carrier.Contains(a)
}

// hexIPv4 reads "0104000A", the kernel's spelling of 10.0.4.1.
func hexIPv4(s string) netip.Addr {
	v, _ := strconv.ParseUint(s, 16, 32)
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], uint32(v))
	return netip.AddrFrom4(b)
}

// hexAddrPort reads "0104000A:01BB", or the longer IPv6 form.
func hexAddrPort(s string) netip.AddrPort {
	host, port, _ := strings.Cut(s, ":")
	p, _ := strconv.ParseUint(port, 16, 16)
	if len(host) == 8 {
		return netip.AddrPortFrom(hexIPv4(host), uint16(p))
	}
	raw, err := hex.DecodeString(host)
	if err != nil || len(raw) != 16 {
		return netip.AddrPort{}
	}
	var b [16]byte
	for i := 0; i < 16; i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	return netip.AddrPortFrom(netip.AddrFrom16(b).Unmap(), uint16(p))
}
