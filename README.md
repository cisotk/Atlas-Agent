# CISOTK Atlas agent

Draws the map of your infrastructure in [CISOTK](https://ciso-toolkit.com). It tells CISOTK what a Linux server is, what runs on it and which machines it talks to.

It can also read Active Directory for Olympus, if you ask for it: see [Active Directory](#active-directory). It never does by itself.

The same facts are used by Achilles, the CISOTK module that shows how an attacker could reach your most important machines. Achilles only calculates, inside CISOTK: it asks the agent for nothing more, and the agent attacks and tests nothing.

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

**It never reads or sends** passwords, keys, file contents, log files, traffic contents, command lines, environment variables or browsing. User names are only sent if you switch on [Active Directory](#active-directory). Addresses of internet visitors are counted, never sent.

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

## Active Directory

Olympus, the CISOTK module for Active Directory, shows who really has power in your domain and how an ordinary account could become its administrator. One Linux server with this agent reads the directory. You install nothing on a Windows server.

1. Create an ordinary user in Active Directory, for example `cisotk`. Give it no rights: by default every user can read what Olympus needs. Give it a long password.
2. On the Linux server:

```sh
sudo ./packaging/install.sh --directory dc1.corp.example.com --directory-user cisotk@corp.example.com
```

It asks for the password and keeps it in `/etc/cisotk-atlas/directory.password`, which only root and the agent can read. Best use the domain controller with the "PDC emulator" role: it hears about every wrong password first.

The agent checks the server's certificate. If your company signs its own, add `--directory-ca ca.pem`.

### What it reads there

| Section | What is sent |
| --- | --- |
| `directory` | Names of accounts, groups and computers. Who is a member of what. Age of passwords, last sign-in (give or take two weeks). Rights that let somebody take over an account, a group, a computer or a policy. Password rules, trusts, certificate templates |
| `signins` | Accounts somebody tried with a wrong password in the last half hour, and accounts used for one of their first five times |

### What it can't do there

- **It can't write.** The LDAP client in [`ldap.go`](ldap.go) knows three messages: sign in, search and sign out. The ones for adding, changing or deleting aren't in the program.
- **It never asks for** passwords, password hashes or keys.
- **It never signs in without TLS.** It would rather stop.
- **Descriptions stay here.** The agent only says whether one looks like it holds a password, never what it says.

It reads everything every 10 minutes, or less often in a large domain: after a read, it rests 20 times as long as the read took. It looks for wrong passwords every 5 minutes.

Names of people are personal data. CISOTK encrypts them with a key of your own account. Mention the use in your records of processing if the GDPR applies to you.

## Settings

`/etc/cisotk-atlas/agent.conf`:

```
api = https://api.example.com
key = atl_...
off = software, links

# Active Directory (optional)
directory = dc1.corp.example.com, dc2.corp.example.com
directory_user = cisotk@corp.example.com
directory_password_file = /etc/cisotk-atlas/directory.password
directory_ca = /etc/cisotk-atlas/directory-ca.pem
```

`off` lists sections that are never read or sent. Add `signins` to stop sending those. Achilles needs `ports`, `links` and `software`: without them it misses attack paths. Restart after a change: `sudo systemctl restart cisotk-atlas`.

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

It looks at connections every 15 seconds and at most things every minute, then sends only what changed. systemd holds it to 10% of one processor and 128 MB. With Active Directory: 50% and 1 GB.

## Without systemd

Build it with `CGO_ENABLED=0 go build`, write the settings file, and run `atlas-agent --config FILE --state FOLDER` as a normal user. The list of services stays empty.

Linux only for now, with Go 1.26 or newer to build.

## The code

| File | |
| --- | --- |
| `facts.go` | Everything that can be sent |
| `client.go` | The three calls to CISOTK, and its possible answers |
| `system.go`, `network.go`, `software.go` | Reading the machine |
| `directory.go`, `ldap.go`, `rights.go` | Reading Active Directory: what, how, and who may do what |
| `config.go` | The settings file |
| `main.go` | The loop |

Tests: `go test ./...`. They run against the small fake machine in `testdata`.

Found a security problem? Please see [SECURITY.md](SECURITY.md).
