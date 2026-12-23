package main

import (
	"bufio"
	"bytes"
	"cmp"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// root is "/" except in the tests.
var root = "/"

func at(path string) string { return filepath.Join(root, path) }

// text reads a small system file, without the spaces around it.
func text(path string) string {
	b, err := os.ReadFile(at(path))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
}

// lines gives each line of a system file to f.
func lines(path string, f func(string)) error {
	h, err := os.Open(at(path))
	if err != nil {
		return err
	}
	defer h.Close()
	s := bufio.NewScanner(h)
	s.Buffer(make([]byte, 64<<10), 4<<20)
	for s.Scan() {
		f(s.Text())
	}
	return s.Err()
}

func readSystem() *System {
	s := &System{Arch: runtime.GOARCH, Kernel: text("/proc/sys/kernel/osrelease"), Hostname: text("/proc/sys/kernel/hostname"),
		Vendor: text("/sys/class/dmi/id/sys_vendor"), Model: text("/sys/class/dmi/id/product_name"), Disks: readDisks()}
	s.OS, s.Version, s.Name = readRelease()

	_ = lines("/proc/cpuinfo", func(l string) {
		k, v, _ := strings.Cut(l, ":")
		switch strings.TrimSpace(k) {
		case "processor":
			s.Cores++
		case "model name", "Model":
			s.CPU = strings.TrimSpace(v)
		case "flags":
			s.Virtual = s.Virtual || slices.Contains(strings.Fields(v), "hypervisor")
		}
	})
	_ = lines("/proc/meminfo", func(l string) {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "MemTotal:" {
			kb, _ := strconv.ParseInt(f[1], 10, 64)
			s.Memory = kb << 10
		}
	})
	_ = lines("/proc/stat", func(l string) {
		if v, ok := strings.CutPrefix(l, "btime "); ok {
			sec, _ := strconv.ParseInt(v, 10, 64)
			s.Booted = time.Unix(sec, 0).UTC()
		}
	})
	for _, v := range []string{"QEMU", "VMware", "Xen", "innotek", "Microsoft Corporation", "Amazon EC2", "Google", "OpenStack", "DigitalOcean", "Hetzner"} {
		s.Virtual = s.Virtual || strings.HasPrefix(s.Vendor, v)
	}
	return s
}

func readRelease() (id, version, name string) {
	_ = lines("/etc/os-release", func(l string) {
		k, v, _ := strings.Cut(l, "=")
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		case "PRETTY_NAME":
			name = v
		}
	})
	return
}

// readDisks lists the real file systems, one entry per device.
func readDisks() []Disk {
	real := []string{"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "nfs", "nfs4", "cifs", "ceph", "vfat"}
	disks, seen := []Disk{}, map[string]bool{}
	_ = lines("/proc/self/mounts", func(l string) {
		f := strings.Fields(l)
		if len(f) < 3 || !slices.Contains(real, f[2]) || seen[f[0]] || strings.HasPrefix(f[1], "/var/lib/docker") {
			return
		}
		seen[f[0]] = true
		mount := strings.ReplaceAll(f[1], `\040`, " ")
		var st syscall.Statfs_t
		if syscall.Statfs(at(mount), &st) != nil || st.Blocks == 0 {
			return
		}
		used := 100 * (st.Blocks - st.Bfree) / st.Blocks
		disks = append(disks, Disk{Mount: mount, Type: f[2], Size: int64(st.Blocks) * int64(st.Bsize), Used: int(used+2) / 5 * 5})
	})
	slices.SortFunc(disks, func(a, b Disk) int { return cmp.Compare(a.Mount, b.Mount) })
	return disks
}

// readServices lists the running systemd services, from the folders systemd
// keeps for them.
func readServices() []string {
	list := []string{}
	dirs, _ := filepath.Glob(at("/sys/fs/cgroup/system.slice/*.service"))
	if len(dirs) == 0 { // older systems
		dirs, _ = filepath.Glob(at("/sys/fs/cgroup/systemd/system.slice/*.service"))
	}
	for _, d := range dirs {
		list = append(list, strings.TrimSuffix(filepath.Base(d), ".service"))
	}
	slices.Sort(list)
	return list
}

// readContainers finds the running containers from the control group of each
// process, which every user may read.
func readContainers() []Container {
	found := map[string]*Container{}
	groups, _ := filepath.Glob(at("/proc/[0-9]*/cgroup"))
	for _, g := range groups {
		b, err := os.ReadFile(g)
		if err != nil {
			continue // the process ended meanwhile
		}
		id, kind := containerOf(string(b))
		if id == "" {
			continue
		}
		c := found[id]
		if c == nil {
			c = &Container{ID: id, Runtime: kind, Programs: []string{}}
			found[id] = c
		}
		if name, err := os.ReadFile(filepath.Join(filepath.Dir(g), "comm")); err == nil {
			if p := string(bytes.TrimSpace(name)); !slices.Contains(c.Programs, p) && len(c.Programs) < 10 {
				c.Programs = append(c.Programs, p)
			}
		}
	}
	list := make([]Container, 0, len(found))
	for _, c := range found {
		slices.Sort(c.Programs)
		list = append(list, *c)
	}
	slices.SortFunc(list, func(a, b Container) int { return cmp.Compare(a.ID, b.ID) })
	return list
}

// containerOf finds a container's id in a line such as
// "0::/system.slice/docker-<64 hex characters>.scope".
func containerOf(cgroup string) (id, kind string) {
	for part := range strings.FieldsFuncSeq(cgroup, func(r rune) bool { return strings.ContainsRune("/\n-.:", r) }) {
		if len(part) == 64 && strings.Trim(part, "0123456789abcdef") == "" {
			id = part[:12]
		}
	}
	if id == "" {
		return "", ""
	}
	for _, k := range []string{"docker", "podman", "crio", "lxc"} {
		if strings.Contains(strings.Replace(cgroup, "libpod", "podman", 1), k) {
			return id, k
		}
	}
	return id, "containerd" // Kubernetes names the folder after the pod
}
