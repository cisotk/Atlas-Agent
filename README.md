# CISOTK Atlas agent

Draws the map of your infrastructure in [CISOTK](https://ciso-toolkit.com). It tells CISOTK what a Linux server is, what runs on it and which machines it talks to.

It is made to be read: a few Go files, no outside libraries. Start with [`facts.go`](facts.go), which lists everything that can be sent.

## What it can't do

- **It takes no orders.** CISOTK can't send it a command, a file, a path or an update. Its only possible answers are in [`client.go`](client.go): "here is your token", "are you there?" and "send everything again".
- **It opens no port.** Every connection goes out, over HTTPS.
- **It changes nothing.** The only file it writes is its own token, in `/var/lib/cisotk-atlas`.
- **It isn't root.** It runs as `cisotk-atlas`, a user with no rights and no login, inside a locked-down systemd service.

## See it before you trust it

This prints exactly what would be sent, and sends nothing:

```sh
go run . --show
```

## What it reads

| Section | What is sent | Read from |
| --- | --- | --- |
| `system` | Name, system, kernel, hardware, disks | `/proc`, `/sys`, `/etc/os-release` |
| `network` | Network cards, addresses, routes, DNS servers | the system, `/proc/net/route`, `/etc/resolv.conf` |
| `ports` | Ports it listens on | `/proc/net` |
| `links` | Who talks to whom: address and port | `/proc/net/tcp`, every 15 seconds |
| `neighbours` | Machines the system already met on its networks | `/proc/net/arp` |
| `services` | Names of running services | `/sys/fs/cgroup` |
| `containers` | Id, type and program names | `/proc/*/cgroup` |
| `software` | Installed packages and versions | the package manager's list |
| `certificates` | When the certificates of its own TLS ports end | its own ports, twice a day |

**It never reads or sends** passwords, keys, file contents, log files, traffic contents, command lines, environment variables, user names or browsing. Addresses of internet visitors are counted, never sent.

It doesn't scan the network. Two sections do more than read a file, both on the machine itself:

- `software` runs `rpm -qa` on Red Hat, Rocky, Alma and SUSE, because their list has no simple format. It is the only program the agent ever runs.
- `certificates` connects to the machine's own usual TLS ports.

## Install

In CISOTK, open **MDR, Atlas, Add machines** and copy the command. It looks like this:

```sh
git clone https://github.com/cisotk/Atlas-Agent.git
cd Atlas-Agent
sudo ./packaging/install.sh --api https://api.example.com --key atl_...
```

The script uses Go to build this source if it is installed. If not, it downloads the latest release and checks its checksum. The same key works for many machines until it expires. Each machine then gets a token of its own, and the key is no longer used.

The machine needs outgoing HTTPS to that address, directly or through a proxy (see the comment in [`cisotk-atlas.service`](packaging/cisotk-atlas.service)).

## Settings

`/etc/cisotk-atlas/agent.conf`:

```
api = https://api.example.com
key = atl_...
off = software, links
```

`off` lists sections that are never read or sent. Restart after a change: `sudo systemctl restart cisotk-atlas`.

### Program names

Linux only tells a normal user about its own programs. So a port shows as "5432", without "postgres". To see the names, add `--program-names` to the install command. It gives the service two rights, `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`, which let it look at the open files of other processes. These are powerful reading rights: leave them out if you don't need the names.

## Check, stop, remove

```sh
atlas-agent --check                  # does CISOTK answer? (run it as root)
journalctl -u cisotk-atlas           # what it says
sudo systemctl stop cisotk-atlas     # pause
sudo ./packaging/install.sh --remove # remove everything
```

If you remove the machine in CISOTK, the agent stops by itself.

## Check a release

Each release is built by GitHub from this source and signed:

```sh
gh attestation verify atlas-agent-linux-amd64.tar.gz --repo cisotk/Atlas-Agent
```

## Load

It looks at connections every 15 seconds and at most things every minute, then sends only what changed. systemd holds it to 10% of one processor and 128 MB.

## Without systemd

Build it with `CGO_ENABLED=0 go build`, write the settings file, and run `atlas-agent --config FILE --state FOLDER` as a normal user. The list of services stays empty.

Linux only for now, with Go 1.26 or newer to build.

## The code

| File | |
| --- | --- |
| `facts.go` | Everything that can be sent |
| `client.go` | The three calls to CISOTK, and its possible answers |
| `system.go`, `network.go`, `software.go` | Reading the machine |
| `config.go` | The settings file |
| `main.go` | The loop |

Tests: `go test ./...`. They run against the small fake machine in `testdata`.

Found a security problem? Please see [SECURITY.md](SECURITY.md).
