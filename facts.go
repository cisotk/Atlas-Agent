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

	// Only with "directory" in agent.conf: Active Directory, for Olympus.
	Directory      *Directory      `json:"directory,omitempty"`
	DirectoryState *DirectoryState `json:"directory_state,omitempty"`
	Signins        *[]Signin       `json:"signins,omitempty"`
}

// sections lists the names "off" accepts.
var sections = []string{"system", "network", "ports", "links", "neighbours", "services", "containers", "software", "certificates", "signins"}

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

// Directory is what Active Directory shows to any of its users. Identifiers
// are the last number of the Windows identifier (512: Domain Admins).
type Directory struct {
	Domain      string        `json:"domain"` // corp.example.com
	SID         string        `json:"sid"`
	Controller  string        `json:"controller"` // the server that was read
	Reader      string        `json:"reader"`     // the account that reads
	Level       int           `json:"level"`      // 7: Windows Server 2016
	Policy      Policy        `json:"policy"`
	Quota       int           `json:"quota"` // computers anybody may add
	LAPS        bool          `json:"laps"`  // local passwords of computers are kept in the directory
	Recycle     bool          `json:"recycle"`
	Anonymous   bool          `json:"anonymous"` // can be read without an account
	Units       []Unit        `json:"units"`     // the first one is the domain
	Groups      []Group       `json:"groups"`
	Accounts    []Account     `json:"accounts"`
	Others      []Other       `json:"others,omitempty"`
	Policies    []GroupPolicy `json:"policies,omitempty"`
	Trusts      []Trust       `json:"trusts,omitempty"`
	Templates   []Template    `json:"templates,omitempty"` // certificates people can ask for
	Authorities []string      `json:"authorities,omitempty"`
	Rights      []Right       `json:"rights"` // who can take over what
	Controllers []Controller  `json:"controllers,omitempty"`
}

// Policy is the rule for passwords.
type Policy struct {
	Length     int  `json:"length"`
	History    int  `json:"history"`
	MaxAge     int  `json:"max_age"`    // days, 0: for ever
	LockAfter  int  `json:"lock_after"` // wrong passwords, 0: never locked
	LockFor    int  `json:"lock_for"`   // minutes
	Complex    bool `json:"complex"`
	Reversible bool `json:"reversible"`
}

// Unit is a folder of the directory.
type Unit struct {
	Name     string       `json:"n"`
	Parent   int          `json:"p"`           // its number in the list, -1 for the domain
	Closed   bool         `json:"c,omitempty"` // takes no group policy from above
	Alone    bool         `json:"a,omitempty"` // takes no rights from above
	Policies []PolicyLink `json:"l,omitempty"`
}

type PolicyLink struct {
	ID     string `json:"i"`
	Forced bool   `json:"f,omitempty"`
}

type Group struct {
	ID      string   `json:"i"`
	Name    string   `json:"n"`
	Unit    int      `json:"u"`
	In      []string `json:"g,omitempty"` // groups it is a member of
	Guarded bool     `json:"m,omitempty"` // Windows protects it as an administrators' group
	Alone   bool     `json:"a,omitempty"`
}

// Account is a person, a service or a computer.
type Account struct {
	ID    string   `json:"i"`
	Name  string   `json:"n"` // the name to sign in with
	Unit  int      `json:"u"`
	In    []string `json:"g,omitempty"`
	Marks string   `json:"m,omitempty"` // one letter each: see "marks" and the end of readDirectory
	Set   int      `json:"p,omitempty"` // when the password was set: days since 1970
	Seen  int      `json:"s,omitempty"` // last sign-in, give or take two weeks
	Alone bool     `json:"a,omitempty"`

	ActsOn []string `json:"d,omitempty"` // services it may use in anybody's name
	Was    []string `json:"w,omitempty"` // identifiers it had before

	Computer bool   `json:"c,omitempty"`
	System   string `json:"o,omitempty"`
	Version  string `json:"v,omitempty"`
	Host     string `json:"h,omitempty"`
}

// Other is a name from elsewhere that is a member of our groups.
type Other struct {
	ID string   `json:"i"`
	In []string `json:"g"`
}

type GroupPolicy struct {
	ID   string `json:"i"`
	Name string `json:"n"`
}

// Trust is another domain whose people can sign in here, or the other way round.
type Trust struct {
	Name      string `json:"n"`
	Direction int    `json:"d"` // 1: they trust us, 2: we trust them, 3: both
	Filtered  bool   `json:"f"` // they can't pretend to be one of ours
	Forest    bool   `json:"forest,omitempty"`
	Inside    bool   `json:"inside,omitempty"` // part of the same forest
}

type Template struct {
	Name      string `json:"n"`
	Free      bool   `json:"free"`       // whoever asks chooses the name on it
	SignIn    bool   `json:"sign_in"`    // it can be used to sign in
	Approved  bool   `json:"approved"`   // somebody must agree first
	ForOthers bool   `json:"for_others"` // it lets its owner ask in the name of others
}

// Right lets From take over To. What: see kinds in rights.go. Class: the right
// is on a unit and is about the users, groups or computers inside it.
type Right struct {
	From  string `json:"f"`
	To    string `json:"t"`
	What  string `json:"w"`
	Class string `json:"c,omitempty"`
}

// Controller is a domain controller and its addresses.
type Controller struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

// DirectoryState tells whether the directory could be read.
type DirectoryState struct {
	Server  string `json:"server"`
	Problem string `json:"problem,omitempty"`

	next time.Time
}

// Signin is an account somebody just tried with a wrong password, or that was
// used for one of its first five times. Nothing is sent about other sign-ins.
type Signin struct {
	Account string     `json:"account"`
	Wrong   *time.Time `json:"wrong,omitempty"`
	Tries   int        `json:"tries,omitempty"`
	In      *time.Time `json:"in,omitempty"`
}
