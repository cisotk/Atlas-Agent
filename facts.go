package main

import "time"

// Facts is everything the agent can send, and nothing else is ever sent.
// To see it for this machine, run: atlas-agent --show
//
// Each field is one section. The agent sends all of them when it starts, then
// only the sections that changed. Any section can be switched off with "off"
// in agent.conf.
type Facts struct {
	System       *System       `json:"system,omitempty"`
	Network      *Network      `json:"network,omitempty"`
	Ports        *[]Port       `json:"ports,omitempty"`
	Links        *Links        `json:"links,omitempty"`
	Neighbours   *[]Neighbour  `json:"neighbours,omitempty"`
	Services     *[]string     `json:"services,omitempty"`
	Containers   *[]Container  `json:"containers,omitempty"`
	Software     *Software     `json:"software,omitempty"`
	Certificates *[]CertExpiry `json:"certificates,omitempty"`
}

// sections lists the names "off" accepts.
var sections = []string{"system", "network", "ports", "links", "neighbours", "services", "containers", "software", "certificates"}

// System describes the machine.
type System struct {
	Hostname string    `json:"hostname"`
	OS       string    `json:"os"`         // debian, ubuntu, rhel...
	Version  string    `json:"os_version"` // 12, 24.04...
	Name     string    `json:"os_name"`    // "Debian GNU/Linux 12 (bookworm)"
	Kernel   string    `json:"kernel"`
	Arch     string    `json:"arch"`
	Virtual  bool      `json:"virtual"`
	Vendor   string    `json:"vendor,omitempty"` // "Dell Inc.", "QEMU"...
	Model    string    `json:"model,omitempty"`
	CPU      string    `json:"cpu,omitempty"`
	Cores    int       `json:"cores"`
	Memory   int64     `json:"memory"` // bytes
	Disks    []Disk    `json:"disks"`
	Booted   time.Time `json:"booted"`
}

// Disk is a mounted file system. Used is rounded to 5%, so that a file being
// written doesn't count as a change.
type Disk struct {
	Mount string `json:"mount"`
	Type  string `json:"type"`
	Size  int64  `json:"size"`
	Used  int    `json:"used"` // percent
}

// Network is how the machine is connected.
type Network struct {
	Interfaces []Interface `json:"interfaces"`
	Routes     []Route     `json:"routes"`
	DNS        []string    `json:"dns"`
}

// Interface is a network card, real or virtual.
type Interface struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac,omitempty"`
	Addresses []string `json:"addresses"` // "10.0.4.12/24"
	Up        bool     `json:"up"`
	Kind      string   `json:"kind"`           // physical, vlan, bond, bridge, virtual
	VLAN      int      `json:"vlan,omitempty"` // for eth0.120: 120
}

// Route is an IPv4 route. To "0.0.0.0/0" is the default gateway.
type Route struct {
	To        string `json:"to"`
	Via       string `json:"via,omitempty"`
	Interface string `json:"interface"`
}

// Port is one that this machine listens on.
type Port struct {
	Protocol string `json:"protocol"` // tcp, udp
	Number   int    `json:"number"`
	Address  string `json:"address"`           // 0.0.0.0, ::, 127.0.0.1, 10.0.4.12...
	Program  string `json:"program,omitempty"` // empty when the agent may not see it
}

// Links are the connections seen since the last report: who talks to whom,
// never what is said.
type Links struct {
	Seen []Link `json:"seen"`
	// Visitors counts the internet addresses that connected to each port. The
	// addresses themselves belong to people and are never sent.
	Visitors map[int]int `json:"visitors,omitempty"`
}

// Link is a TCP connection. Port is the port on the side that listens.
type Link struct {
	Direction string `json:"direction"` // in, out
	Address   string `json:"address"`   // the other machine
	Port      int    `json:"port"`
	Program   string `json:"program,omitempty"` // on this machine
}

// Neighbour is a machine on the same network that this one already knows,
// read from the system's own table. The agent never searches for them.
type Neighbour struct {
	Address   string `json:"address"`
	MAC       string `json:"mac"`
	Interface string `json:"interface"`
}

// Container is a running container. Names and images need full control of
// Docker, which this agent doesn't ask for.
type Container struct {
	ID       string   `json:"id"`      // first 12 characters
	Runtime  string   `json:"runtime"` // docker, containerd, podman, crio, lxc
	Programs []string `json:"programs"`
}

// Software is what the package manager installed.
type Software struct {
	Manager  string    `json:"manager"` // dpkg, apk, rpm
	Packages []Package `json:"packages"`
}

// Package is an installed package. Source is what it was built from: security
// notices are written for sources.
type Package struct {
	Name          string `json:"n"`
	Version       string `json:"v"`
	Source        string `json:"s,omitempty"`  // when different from Name
	SourceVersion string `json:"sv,omitempty"` // when different from Version
}

// CertExpiry is the certificate one of this machine's own ports shows to
// anybody who connects.
type CertExpiry struct {
	Port    int       `json:"port"`
	Subject string    `json:"subject"`
	Names   []string  `json:"names,omitempty"`
	Issuer  string    `json:"issuer"`
	Until   time.Time `json:"until"`
}
