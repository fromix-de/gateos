# gateOS manual

[Deutsch](HANDBUCH.md) | **English**

This manual describes the installation, operation and technology of gateOS. It is written for administrators who run a
system and for auditors who want to understand what happens in the background. Knowledge of OpenBSD helps but is not
needed for everyday work. All addresses are examples.

**Introduction:** [What is gateOS?](#what-is-gateos) · [Principles](#principles) · [Architecture](#architecture) ·
[Installation](#installation) · [gatectl](#the-gatectl-command)

**Operation:** [Network](#network) · [DNS](#dns) · [Packet filter](#packet-filter) ·
[Access and accounts](#access-and-accounts) · [System settings](#system-settings) · [Cluster](#cluster-of-two-nodes) ·
[Backup](#backup-and-restore) · [Updates](#updates) · [Troubleshooting](#troubleshooting)

**Background:** [Technology in detail](#technology-in-detail) · [Working by hand](#working-by-hand) ·
[Important files](#important-files) · [Limits](#limits)

## What is gateOS?

gateOS is a platform for security appliances: devices that perform exactly one task at a network boundary. It consists
of three layers:

| Layer | Task |
|---|---|
| OpenBSD 8.0 (amd64) | Kernel, packet filter PF, OpenSSH, name resolution, time, logging. Unmodified, from the signed original files. |
| gateOS | Installer, hardened templates, the command `gatectl`, cluster, backup and updates |
| Product | The actual service with its web interface, optional. For example [patchGate](https://github.com/fromix-de/patchgate) with the proxy Squid or [syslogGate](https://github.com/fromix-de/sysloggate) with the log service syslog-ng |

### With or without a product

Every installation medium contains exactly one profile. It defines what gateOS knows about the product: services,
accounts, rules of the packet filter, sources of the clients and files to synchronise.

| Medium | Contents |
|---|---|
| `gateos-…-amd64.iso` | gateOS without a product: hardened system, managed with `gatectl` at the console and over SSH |
| `patchgate-…-amd64.iso` | gateOS with patchGate |
| `sysloggate-…-amd64.iso` | gateOS with syslogGate |

Without a product there is no web interface, there are no sources of clients and there is no cluster, because the
cluster synchronises the state of a product. Everything else is the same. Rules for services you run yourself then
belong in `/etc/pf.d/gateos.conf`. Changing the profile of an installed system is not supported; install again from the
matching medium.

## Principles

1. **OpenBSD stays visible.** The configuration is kept in the usual files of OpenBSD. gateOS has no second database
   next to them. Anyone who knows OpenBSD can use the familiar tools at any time.
2. **Everything that is not allowed is forbidden.** This includes outbound connections of the system itself.
3. **Your own changes are preserved.** `gatectl` changes only the lines concerned. If it does not understand a file, it
   refuses the change instead of overwriting the file.
4. **Locking yourself out is reversible.** Changes that can cost you the access are on probation first.
5. **Nothing fails silently.** Every change is checked, logged and taken back on an error. If taking it back fails, the
   system log says so.
6. **Only signed software is installed.** This applies to OpenBSD, packages, gateOS and the product.
7. **No dependence on the vendor.** No telemetry, no account, no cloud. Operation and updates are possible without
   internet access.

## Architecture

### Roles of the network cards

Each card (or [VLAN or link aggregation](#link-aggregations-and-vlans)) has a role:

| Role | In the installer | Task |
|---|---|---|
| MGMT | management | SSH and web interface |
| INT | clients | receives the requests of the clients |
| EXT | internet | leads to the destinations |

INT and EXT may share a card, and so may all three roles. Three cards are recommended, because only then are the
networks physically separated as well.

### Routing domains

A routing domain (`rdomain`) is a separate routing table in the kernel. gateOS uses two of them:

```mermaid
flowchart LR
    C["Clients"] --> I
    A["Administration"] --> M
    subgraph R1["Routing domain 1: services"]
        I["Card INT"] --- S["Service of the product,<br>unbound_1"] --- E["Card EXT"]
    end
    subgraph R0["Routing domain 0: management"]
        M["Card MGMT"] --- V["sshd, web interface,<br>gatectl, unbound_0"]
    end
    E --> N["Destinations"]
```

There is no route between the domains. A client in the service network therefore cannot reach the management even if a
rule of the packet filter is missing. Each domain has its own default gateway and its own resolver. If all roles are on
one card, there is only domain 0 and this separation does not exist.

### Services

| Service | Task | Default |
|---|---|---|
| `sshd` | administration over SSH, root login disabled | on |
| `unbound_0`, `unbound_1` | name resolution per routing domain, reachable only locally | on if DNS servers are given |
| `ntpd` | time | on |
| `syslogd` | logs, optionally sent to a server | on |
| `cron` | [alarms](#alarms), synchronisation of the cluster, your own jobs | on |
| `snmpd` | monitoring, read-only | off |
| `sndiod`, `slaacd` | audio and IPv6 autoconfiguration | disabled, not needed |
| depends on the product, e.g. `patchgate` and `squid` | product | on |

## Installation

### Requirements

- an amd64 processor, booting by BIOS or UEFI
- 2 GB of memory (tested) and at least 11 GB of disk space. More space mainly benefits `/var`, which holds logs and
  caches.
- one to three network cards, three recommended
- access to the console: a screen, a remote management card or a hypervisor. It remains important later, see
  [Troubleshooting](#troubleshooting).
- the values you will be asked for: addresses, gateways, DNS servers, networks of the administrators and clients

Compare the SHA-256 checksum of the medium with the published one and verify the signature of the checksum list. Each
product has a key of its own (`fromix-gateos-1.pub`, `fromix-patchgate-1.pub`, `fromix-sysloggate-1.pub`), kept in the
repository of the product under `keys`. On an OpenBSD system both are done in one step:

```sh
signify -C -p fromix-patchgate-1.pub -x SHA256.sig patchgate-1.0.0-amd64.iso
```

### Procedure

1. Choose the **language**: German or English. This also sets the keyboard layout.
2. Check the **hardware**: memory, disks and network cards are shown.
3. Choose the **target disk**. The installer **erases it completely** and asks once more before it does.
4. Choose the **mode** (only with a product): a single system or “Second node of a pair” ([Pairing nodes](#pairing-nodes)).
5. Assign the **roles**. If you do not know which port belongs to which card, unplug the cable: the link display
   changes. `b` combines cards into a link aggregation with LACP, `+` creates a VLAN on the selected card or
   link aggregation, `-` removes either again. For the switch see
   [Link aggregations and VLANs](#link-aggregations-and-vlans).
6. Enter the **addresses**. A fixed address is recommended for the management and required on all cards for a cluster.
   The card of the clients needs no gateway.
7. Set up the **system**: host name, DNS domain, separate DNS servers for management and services, time servers, time
   zone, optionally an HTTP proxy for updates and, if the product uses one, a parent proxy.
8. Create the **administrator**. The password needs at least 12 characters and applies to SSH, the web interface and
   root at the console.
9. Define the **access**: networks that may reach SSH and the web interface, and with a product the networks of
   the clients.
10. Check the **summary** and start. The installation takes a few minutes and needs no internet access.

### Partitions

| Area | Size | Content |
|---|---|---|
| `/` | at least 1 GB | base system, configuration |
| swap | 1 to 4 GB | swap space |
| `/tmp` | 1 to 4 GB | temporary files |
| `/usr` | 2 to 6 GB | programs of OpenBSD |
| `/usr/local` | 2 to 8 GB | packages, gateOS, product |
| `/var` | from 4 GB, receives most of the rest | logs, caches, product data |

The disk is not encrypted, because the device would otherwise need input at the console after every restart. Protect the
device against physical access.

### First start

At the first start the system loads missing firmware and installs outstanding patches of OpenBSD, provided it can reach
the internet. A patched kernel becomes active only after another restart; the console points this out. The system checks
that all patches are installed and repeats missing ones. What remains open is shown at the console, in the mail to root and
in the system log; run `syspatch` to install it.

After every start the console shows how the system can be reached and the fingerprint of the web certificate. The
certificate is self-signed. **Compare the fingerprint with the one in your browser before the first login.**

## The gatectl command

`gatectl` is the central tool at the console and over SSH. The web interface uses it in the background as well, so both
always show the same state. The command needs root privileges:

```sh
doas gatectl show
```

The following examples omit `doas`. The output is always in English, the complete reference is `man gatectl`.

### Commands at a glance

| Command | Task |
|---|---|
| `gatectl show [part]` | show the state: `interfaces`, `routes`, `dns`, `access`, `accounts`, `outbound`, `ha`, `system`, `alarms`, `updates`, `sbom` |
| `gatectl interface card …` | change address, routing domain, role, gateway and DNS of a card |
| `gatectl route add\|change\|delete …` | routes and default gateways |
| `gatectl dns [-T rdomain] server …` | DNS servers |
| `gatectl access mgmt\|clients source …` | sources of management and clients |
| `gatectl set …` | host name, time, syslog, SNMP, mirror and HTTP proxy |
| `gatectl confirm`, `gatectl rollback` | confirm a change or take it back |
| `gatectl ha …` | [cluster](#cluster-of-two-nodes) |
| `gatectl backup create\|verify\|restore\|rollback` | [full backup](#backup-and-restore) |
| `gatectl backup test\|send`, `gatectl set backup …` | [Backup on another system](#backing-up-to-another-system-every-night) |
| `gatectl update check\|system\|product\|rollback` | [updates](#updates) |
| `gatectl sync` | adapt the packet filter to services changed by hand |
| `gatectl version` | version of gateOS |

### How a change works

1. `gatectl` checks the values against the running system. A route to an unreachable gateway, for example, is refused.
2. It shows the previous and the new state with the file concerned and asks `Apply? [y/N]`.
3. It writes the file, activates the change and checks the result.
4. If a step fails, it restores the previous state.

`-n` only checks and shows, without changing anything. `-j` prints JSON for scripts with `show` and `update check`.
Options can be combined, `-T0` and `-T 0` are the same. The exit status is 0 on success, 1 on failure or refusal and 2
if called wrongly. Services are still started and stopped with `rcctl`.

### Changes on probation

Anyone who changes the management address over the network can lock themselves out. Such changes therefore become active
at once, but only for 120 seconds:

```mermaid
sequenceDiagram
    participant A as Administrator
    participant G as gateOS
    A->>G: activate the change
    G->>G: remember the old state, activate the new one
    alt a new login succeeds
        A->>G: new SSH session, gatectl confirm
        G->>G: store the change permanently
    else no confirmation within 120 seconds
        G->>G: restore the old state
    end
```

- This applies to changes in routing domain 0, of the roles and of the management sources.
- Confirm in a **new** SSH session. A session that existed before the change does not prove that the device can still be
  reached and is refused. In the web interface, confirm on the page for changes in the settings.
- New management sources must be confirmed from an address that the new list permits.
- The local console does not depend on the network and may confirm in the same session. Check first that the device can
  be reached over the network.
- A lost connection or a restart during this time also takes the change back.
- Only one change can wait for its confirmation. Until then, further changes of the network and the access lists are
  locked.

`gatectl rollback` takes back a waiting change at once. If none is waiting, it takes back the last change of the network
after a question, once, and only if the files have not changed since.

## Network

### Cards and addresses

```sh
gatectl show interfaces
gatectl interface em0 address 192.0.2.2/24 gateway 192.0.2.1
gatectl interface em1 dhcp
gatectl interface em3 rdomain 0 address 198.51.100.2/24    # a card not in use so far
gatectl interface em3 delete                               # only without a role
```

All values of one call are one change. If the management network changes, give the new gateway in the same call. Network
and broadcast addresses, overlaps within a routing domain and changes after which a gateway or a route would no longer
be reachable are refused.

A card without a role accepts only ping and the services permitted by the access lists. SSH and the web interface stay
on the management card. DHCP is possible only while the routing domain has no default gateway.

`gatectl` does not change cards with several addresses of one protocol or your own `!` commands; maintain these
[by hand](#working-by-hand).

### IPv6

Every card, link aggregation and VLAN can have a static IPv6 address beside its IPv4 address, set in the installer, in the
web interface under **Settings › Network** or with `gatectl`. Without an IPv6 address the card accepts no IPv6.

```sh
gatectl interface em0 address6 fd00:0:0:1::2/64
gatectl interface em2 address6 2001:db8:0:3::2/64 gateway6 fe80::1%em2
gatectl route add -T 1 fd00:20::/48 fd00:0:0:2::fe
gatectl interface em0 noaddress6
```

- **Transition:** patchGate and syslogGate open connections of their own to the outside. Clients can therefore use IPv4
  while the way to the Internet uses IPv6, and vice versa. With both protocols on the external card Squid chooses for
  each destination. With IPv6 only on the outside, destinations without an IPv6 address are reachable only through NAT64/DNS64
  of the provider.
- **Static addresses only:** the packet filter blocks router advertisements, DHCPv6 and redirects, so that no foreign
  device sets an address or a route. gateOS does not forward packets.
- **Gateway:** a link-local address needs the network interface, for example `fe80::1%em2`.
- **Access:** the sources for management and clients take addresses and networks of both protocols. A list without an
  IPv6 entry admits no IPv6.
- **Web interface and proxy:** the proxy follows the address of the card. The web interface listens on the addresses under
  **Settings › Web interface**, for example `192.0.2.2:8443 [fd00:0:0:1::2]:8443`; add an IPv6 address there that was set
  up later.
- **Duplicate address:** if another system already uses the address, the message about the change names it.

### Link aggregations and VLANs

A link aggregation (`aggr0` to `aggr9`) combines up to eight network cards with LACP (IEEE 802.1AX). If one line fails,
the others take over. A VLAN (IEEE 802.1Q) is on a card or a link aggregation and is named after its ID.

```sh
gatectl interface aggr0 ports em2,em3 noaddress                          # only carries VLANs
gatectl interface vlan30 parent aggr0 address 198.51.100.2/24 rdomain 1
gatectl interface vlan30 role int
gatectl interface aggr0 ports em2,em4                                    # exchange a card
gatectl interface vlan30 delete                                          # first the VLAN,
gatectl interface aggr0 delete                                           # then the link aggregation
```

- **Switch:** the ports of a link aggregation must belong to an LACP group there as well, VLANs must be tagged. A static
  link aggregation without LACP does not work.
- **Peer:** a link aggregation belongs on a switch, not directly on a second gateOS system. Two peers with `aggr(4)` can
  block each other when they start at the same time. The card concerned then stays without connection in the link
  aggregation until it is restarted with `ifconfig em2 down` and `ifconfig em2 up`.
- **Cards:** they must not be in use otherwise. The first one gives the link aggregation its MAC address and stays in it
  until it is deleted.
- **Interruption:** after the start and after a change of its address, a link aggregation has no connection for some
  seconds until LACP has negotiated with the switch.
- **Failure of a line:** `show interfaces` names the card, an [alarm](#alarms) follows after two minutes.
- **Management:** its card can be put into a link aggregation in the installer. Later this is only possible
  [by hand](#working-by-hand) at the console.
- **Node link** of a cluster: neither on a VLAN nor on a link aggregation.
- **Virtual machines:** make the link aggregation on the virtualisation host, not in gateOS. In the lab (VirtualBox,
  `virtio`) the virtual card dropped packets to the MAC address of the link aggregation although LACP was negotiated.

In the web interface, link aggregations and VLANs are under **Settings › Network**. Address and role follow there in a
second step.

### Routes

```sh
gatectl show routes
gatectl route add -T 1 10.20.0.0/16 198.51.100.254
gatectl route change -T 1 default 203.0.113.1
gatectl route delete -T 1 10.20.0.0/16
```

Without `-T`, routing domain 0 applies. `show routes` also names the file a route comes from: `/etc/mygate` for the
default gateway of the management, otherwise the file `/etc/hostname.*` of the card.

### Moving roles

MGMT stays on its card. INT and EXT can be moved:

```sh
gatectl interface em2 address 203.0.113.2/24 role int,ext gateway 203.0.113.1 dns 203.0.113.53
gatectl interface em1 address 198.51.100.2/24 role int
```

- INT and EXT leave the management card together and return to it together. After that they can be spread over two cards.
- The first separation creates routing domain 1. This requires DNS servers for the services and usually a gateway. The
  resolver of the management must already be set up.
- `gatectl` changes interfaces, packet filter, resolver, services and the address of the product in one step. Its
  service restarts. The clients have to be changed to the new address.
- The change has to be confirmed. The time starts when the services have been restarted.
- It is not possible with shared addresses of a cluster (first `gatectl ha unshare`), with rules that differ from the
  template, and while routes lead over the card.

## DNS

```sh
gatectl show dns
gatectl dns 192.0.2.53 192.0.2.54            # management
gatectl dns -T 1 203.0.113.53 203.0.113.54   # services
```

Each routing domain has its own resolver (`unbound`), which answers only locally and forwards all queries to the given
servers. The internal DNS of the management thus learns nothing about the destinations of the clients. Up to eight IP
addresses are allowed per domain.

`gatectl` checks the new file with `unbound-checkconf`, adapts the packet filter and restarts the resolver. If a server
does not answer, the change stays and the message names the server.

The local resolver does not validate DNSSEC signatures, because internal zones below a signed public zone would
otherwise be considered forged. The DNS servers you enter must therefore be trustworthy.

## Packet filter

The packet filter PF blocks everything by default. The rules are in `/etc/pf.conf`, those of the profile in
`/etc/pf.d/<profile>.conf`, for example `/etc/pf.d/patchgate.conf`.

### Inbound

| Allowed | From | To |
|---|---|---|
| SSH (22) | management sources | management card |
| Web interface (8443) | management sources | management card |
| Proxy (3128) | permitted clients | address of the role INT |
| Syslog (514 and the ports of the listeners) | permitted senders | only syslogGate: address of the role INT; 514 is redirected to 5514 |
| Ping | everyone | all cards |
| SNMP (UDP 161) | permitted monitoring systems | management card, only if switched on |
| SSH of the partner | the other node | only in a cluster |

SSH is limited per source to 10 simultaneous connections and 5 new ones in 8 seconds. Spoofed senders and invalid
address ranges are dropped.

The same rules apply to [IPv6](#ipv6). Neighbour discovery is also allowed, as IPv6 does not work without it.

### Outbound

The system itself, too, may do only what it needs. Each rule applies to a particular service account:

| Rule | Account | Destination |
|---|---|---|
| `out.dns` | `_unbound` | configured DNS servers |
| `out.ntp` | `_ntp` | configured time servers, UDP 123 |
| `out.dhcp` | all | DHCP servers |
| `out.syslog` | `_syslogd` | log server over TCP or TLS; a UDP target uses `out.root` |
| `out.mail` | `_smtpd` | mail relay |
| `out.update` | `_syspatch`, `_pkgfetch`, `_file` | update sources, TCP |
| `out.pair` | root | SSH to the other node |
| `out.ping`, `out.traceroute` | all | network tests |
| `out.squid` | `_squid` | ports from the settings of patchGate or parent proxy, never over the management card if it is separate |
| `out.patchgate` | `_patchgate` | DNS servers, mail relay and directory servers of patchGate |
| `out.syslogng` | `_syslogng` | addresses and ports of the targets of syslogGate, never over the management card if it is separate |
| `out.sysloggate` | `_sysloggate` | DNS servers, mail relay and directory servers of syslogGate |
| `out.root` | root | TCP and UDP unrestricted, every connection is logged |

root is not restricted, because root could change the rules anyway. Personal accounts can only use ping and traceroute
to the outside.

**Address or name?** Enter servers as IP addresses where possible. The packet filter then allows exactly this
destination. With a host name, all addresses are allowed on the matching port, because PF resolves names only when the
rules are loaded.

```sh
gatectl show outbound            # allowed destinations
gatectl sync                     # after a change by hand, before restarting the service
pfctl -vsr                       # rules with counters
tcpdump -nettr /var/log/pflog    # blocked packets
```

The destinations are in `/etc/pf.d/outbound.conf`. Only `gatectl` writes this file, derived from the settings of the
services. Changes made with `gatectl` or the web interface update it automatically, and so does every start.

## Access and accounts

### Setting the sources

```sh
gatectl show access
gatectl access mgmt 192.0.2.0/24 198.51.100.7    # SSH and web interface
gatectl access clients 10.20.0.0/16              # clients of the product
```

The command always replaces the whole list. Changes of the management are on probation and must be confirmed from an
address of the new list, see [Changes on probation](#changes-on-probation). Existing connections stay open; end them
individually if necessary.

> **Not for emergencies:** after a security incident the old access must not return automatically. In that case remove
> the source [by hand](#working-by-hand) at the console and end existing connections.

If the rules differ from the template, `gatectl` does not change them. Then, too, only editing by hand helps.

### Personal accounts

Every administrator should use an account of their own. The first one is created by the installation, further ones in
the web interface. On request this also creates an OpenBSD account for SSH:

- the same name and password as in the web interface, plus public SSH keys (Ed25519, ECDSA, FIDO2, or RSA from 3072
  bits),
- member of the groups `gateadmin` and `wheel`; with `doas` and its own password it gains root privileges,
- changing the password, withdrawing the role and deleting take effect on the system account at once. When deleting,
  `gatectl` ends the processes of the account and removes its home directory,
- the keys of the web interface are the ones that count: the next account change removes keys that exist only in
  `~/.ssh/authorized_keys`. The page shows them as “system only” and adopts them on request.

Without a product, create the account with the tools of OpenBSD, as root:

```sh
useradd -m -g =uid -G wheel,gateadmin -L staff NAME
passwd NAME
```

`gatectl` manages only accounts of the group `gateadmin` and never touches root, service accounts or accounts you
created yourself. `gatectl show accounts` lists all accounts with a shell, their groups and the fingerprints of their
keys. Every change is recorded in the system log and in the audit log of the web interface.

### SSH only with a key

By default SSH accepts keys and passwords. The second factor of the web interface does not apply to SSH; whoever uses it
should therefore limit SSH to keys:

```sh
gatectl set ssh key          # only with a key
gatectl set ssh password     # with a key or a password again
```

In the web interface the switch is under *Access lists (ACL)*. It can only be switched on after a managed administrator
has signed in over SSH with a stored key, so nobody locks themselves out with a wrong key. The console still accepts the
password, and there as in the web interface the switch can be taken back at any time. It writes two lines at the start
of `/etc/ssh/sshd_config`; `Match` blocks you added there yourself can differ from it.

### Web interface

The web interface of the product shows the same settings as `gatectl`. It collects changes in a shared draft, which you
check and activate together. For system settings it asks for the password and, where switched on, the one-time code again. If someone has changed the state at the
console in the meantime, the entry concerned is refused instead of overwritten. Details are in the
manual of [patchGate](https://github.com/fromix-de/patchgate/blob/main/docs/MANUAL.md) or
[syslogGate](https://github.com/fromix-de/sysloggate/blob/main/docs/MANUAL.md).

## System settings

`gatectl show system` shows host name, version, time, time servers, log target and SNMP.

### Name and time

```sh
gatectl set hostname gate1.example.org
gatectl set timezone Europe/Berlin
gatectl set ntp 192.0.2.123 192.0.2.124
gatectl set ntp -t 192.0.2.123
```

`ntpd` corrects deviations slowly. With `-t` the servers are trusted: if the clock is slow at the start, `ntpd` sets it
at once. It never sets a fast clock back; use `date` at the console for that. NTP is not protected against forgery, so
use `-t` only with your own time servers on a protected network. `-t` requires IP addresses. NTP always uses UDP port
123.

### Sending logs to a server

```sh
gatectl set syslog udp://192.0.2.50:514
gatectl set syslog tls://192.0.2.50:6514 /root/log-ca.pem
gatectl set syslog none
```

TLS is recommended. `syslogd` verifies the certificate of the server with the given CA, or with the certificates of the
system if none is given. If you need a client certificate, set it up at the console. With TCP and TLS the web interface
watches the connection and reports a failure. With UDP this is not possible.

### Alarms

gateOS checks its own state every minute. `gatectl show alarms` shows what needs attention at the moment:

| Alarm | Cause |
|---|---|
| File system | 90% full or more |
| Service | an enabled service is not running |
| Packet filter | not active |
| Clock | no time server for 30 minutes |
| Network card | a card with a role has no link |
| Link aggregation | a card has not been working in it for two minutes |
| Log server | connection over TCP or TLS interrupted |

An alarm begins after about two minutes and ends when the cause has been gone for five minutes. Both are written to the
system log and therefore also reach the log server. With a product, its web interface sends an e-mail at once if you want
it to (**Settings › Notifications**). Without a running product the mail goes to root; forward root to a mailbox that is
read in `/etc/mail/aliases`.

If the whole device fails, it cannot report that itself. This needs monitoring from outside, for example with SNMP.

### Alarms

gateOS checks its own state every minute. `gatectl show alarms` shows what needs attention at the moment:

| Alarm | Cause |
|---|---|
| File system | 90% full or more |
| Service | an enabled service is not running |
| Packet filter | not active |
| Clock | no time server for 30 minutes |
| Network card | a card with a role has no link |
| Link aggregation | a card has not been working in it for two minutes |
| Log server | connection over TCP or TLS interrupted |

An alarm begins after about two minutes and ends when the cause has been gone for five minutes. Both are written to the
system log and therefore also reach the log server. With a product, its web interface sends an e-mail at once if you want
it to (**Settings › Notifications**). Without a running product the mail goes to root; forward root to a mailbox that is
read in `/etc/mail/aliases`.

If the whole device fails, it cannot report that itself. This needs monitoring from outside, for example with SNMP.

### Monitoring with SNMP

SNMP is off by default. It answers only read requests and only on the address of the management card.

```sh
gatectl set snmp source 192.0.2.60      # who may ask
gatectl set snmp user monitor sha256    # asks for two passwords
gatectl set snmp on
gatectl show system
```

| Setting | Value in the monitoring system |
|---|---|
| Version | SNMPv3, security level `authPriv` |
| Authentication | HMAC-SHA-256, SHA-384 or SHA-512, as chosen |
| Encryption (privacy) | AES-128 (`CFB128-AES-128`), not DES, AES-192 or AES-256 |

- SNMPv2c can be allowed for older systems with `gatectl set snmp community`, but transmits everything
  **unencrypted**.
- Command lines of processes and addresses from the tables of the packet filter are never shown, the ARP table only
  after `gatectl set snmp arp on`.
- gateOS sends no traps. Events are reported by syslog and e-mail.
- The MIB files are in `/usr/share/snmp/mibs` and can be downloaded in the web interface.
- In a cluster the settings apply to both nodes. Query each one at its own address.
- The identifier (`engineID`) depends on the host name. After renaming and a restart of `snmpd` the monitoring system
  has to discover the node again.
- `gatectl` does not overwrite an `/etc/snmpd.conf` you wrote yourself.

### Sources for updates

```sh
gatectl set mirror https://mirror.example.org/pub/OpenBSD
gatectl set proxy update@192.0.2.80:3128    # asks for the password
gatectl set proxy none
```

The proxy also applies to `syspatch` and `pkg_add` at the console. The password is stored readable in
`/etc/gateos/system.conf` (root only) and `/etc/profile` (group `wheel` only).

## Cluster of two nodes

Two systems form a pair. One is the **master** and serves the shared addresses, the other one is the **backup** and
takes over on a failure. The cluster uses only components of OpenBSD: CARP for the addresses, pfsync for the states of
the packet filter and SSH for the synchronisation.

```mermaid
flowchart TB
    C[Clients] --> V((shared addresses, CARP))
    V --> A[gate1, master]
    V -.-> B[gate2, backup]
    A <-->|node link: SSH, pfsync| B
```

**Status:** the cluster is implemented and has been tested completely in a lab with two virtual machines. Proof on real
hardware is still outstanding.

### What is synchronised

| Equal on both nodes | Separate for each node |
|---|---|
| rules, users and settings of the product; with patchGate the CA of the TLS inspection, with syslogGate the certificates and keys of the TLS connections | host name |
| DNS, time, syslog, SNMP, sources for updates | own addresses and roles of the cards |
| access lists, SSH login, routes and gateways | SSH host keys |
| administrator accounts with password and SSH keys | web certificate |

### Pairing nodes

On the first node, all cards with a role need fixed addresses. A free card that connects both devices directly
(**node link**) is recommended. Without it the connection uses the management network.

**1. On the first node**, give the name and the own addresses of the second one:

```sh
gatectl ha add -l em3 gate2 mgmt=192.0.2.12 int=198.51.100.12 ext=203.0.113.12
```

The command shows a code of twelve characters. It is valid for two hours and for one node. Treat it like a password.

**2. Install the second node** and choose the mode “Second node of a pair” in the installer. Assign the roles as on the
first node, the connecting card as node link, and enter the code. At its first start the system pairs itself, takes over
the configuration and restarts. Until then it accepts no connections. If the pairing fails, the console asks for a new
code. If the first node refuses a correct code, the way usually does not match: for a code created with `-l`, the card must be
set to “node link” in the installer.

A system that is already set up joins as follows. **Its configuration is replaced**, so back it up first:

```sh
gatectl ha join -l em3        # or: gatectl ha join 192.0.2.11
```

**3. Check:** `gatectl show ha` must report `equal` on the first node.

### Shared addresses

```sh
gatectl ha share int=198.51.100.11 ext=203.0.113.11
```

The present addresses of the cards INT and EXT become shared addresses; nothing changes for the clients. The first node
gets the given addresses as its own. Existing connections are interrupted once.

- Upstream firewalls must allow the **own** addresses of both nodes outbound, because connections are made from them.
- The CARP group (VHID) is the last byte of the address. If the number is already used on the network, set another one
  with `-v`.
- If the management is on the same card, the change is on probation. The web interface must not be bound to this address
  then. Without a node link, run `gatectl ha address NEW-ADDRESS` on the partner afterwards.
- `gatectl ha unshare` on the master ends the sharing.

### Behaviour on a failure

- If the master or one of its cards fails, the other node **always** takes over, even if its state may be outdated. The
  web interface, e-mail, the system log and `gatectl show ha` point this out clearly.
- The addresses change within a few seconds. The web interface of the new master allows changes only after the next
  comparison, that is after about a minute.
- Connections to the product are interrupted by the change and must be established again. Other connections through
  the packet filter survive only with a node link and equal names of the cards.
- A node that returns stays the backup unless it is the preferred master.
- If both nodes are separated from each other on all networks, both can be master. Therefore connect them to separate,
  protected power circuits and connect the node link directly.

### Choosing the master

```sh
gatectl ha master gate2         # gate2 takes over at once
gatectl ha prefer gate1         # gate1 becomes master again after its return
gatectl ha prefer -w 0 gate1    # without waiting
gatectl ha prefer none          # default: the present master stays
```

The commands take effect on both nodes and run on either. The preferred master takes over when both states have been
equal for five minutes without interruption; `-w` sets 0 to 1440 minutes. With a short time the addresses change more
often if a node is unstable.

`ha master` refuses the change while the states differ. `-f` forces it; the new master then works with its own state. A
change by hand has priority: the preferred node then stays the backup until it restarts, is chosen again or the other
one fails.

### Conflicts

Every minute the second node compares both states, and the older one is replaced by the newer one. If both were changed,
nothing is overwritten and `gatectl show ha` reports a conflict. You decide:

```sh
gatectl ha resolve local      # the state of this node counts
gatectl ha resolve partner    # the state of the other node counts
```

Changes you make in files by hand are reported as a difference but not transferred by themselves. `ha resolve` serves
this case as well. On the backup, shared settings are locked in the web interface.

### Maintenance in the cluster

| Task | Procedure |
|---|---|
| Update | Update and check the backup first, then switch to it with `gatectl ha master`, then update the previous master. Between different versions the synchronisation pauses; change nothing during this time. |
| Replace a node | On the remaining node `gatectl ha leave`, then `gatectl ha add` and pair the new node. It receives the shared addresses by itself. |
| Restore a backup | End the pair with `gatectl ha leave` first and pair again afterwards. The backup does not contain the pairing. |
| End the pair | `gatectl ha leave` removes account, keys and rules on both nodes. The master keeps the shared addresses. If the partner cannot be reached, run the command there as well before it returns to the network. |

## Backup and restore

### Creating a backup

```sh
gatectl backup create /root/gate1.gbk
gatectl backup verify /root/gate1.gbk
```

The backup is a single, encrypted file. The passphrase needs at least 12 characters. It contains:

- `/etc` with accounts, SSH host keys, network, packet filter, Squid and the CA of the TLS inspection,
- resolvers, cron jobs and SSH keys of the accounts,
- the data of the products including the web certificate.

Add further paths line by line to `/etc/gateos/backup.extra`. Logs, caches, sessions and the pairing of a cluster are
not included. The web interface pauses briefly for the backup, the actual service (Squid or syslog-ng) keeps running. If a mandatory part is
missing, the command ends with an error.

**Keep the file and the passphrase separately and outside the device.** Without the passphrase the backup is lost.
`backup verify` checks it at any time, also on another gateOS system.

### Backing up to another system every night

On request gateOS transfers a full backup with SFTP every night. In the web interface this is under *Settings ›
Operation › Backup on another system* (only administrators change it), at the console:

```sh
gatectl show backup                                   # shows the key of this system
gatectl set backup server gate@backup.example.org /srv/gate
gatectl set backup passphrase                         # asks for the passphrase
gatectl backup test
gatectl set backup on
gatectl backup send                                   # back up at once, as a check
```

1. On the server, create an account for SFTP only and a directory per system or pair. Enter the key shown in its
   `authorized_keys`, preferably with `restrict,command="internal-sftp"` in front. In a cluster each node has its own
   key, the settings apply to both.
2. Compare the **host key** of the server. `gatectl` shows its fingerprint when the server is entered, on the server
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` prints it. From then on gateOS accepts only this key.
3. Keep the **passphrase** apart from the backups. The system does not store it, only a public key made from it, and
   therefore cannot read its own backups.

The run starts within the configured hour (2 o'clock by default). It checks the connection first, then creates the
backup; the web interface pauses briefly and open sessions end. The size on the server is compared. After a failure up
to two more attempts follow. A failure is [reported](#alarms), and so is a last backup older than 50 hours.

gateOS deletes older backups of this system on the server, 14 stay by default. `gatectl set backup keep 0` keeps all: if
the server cleans up itself and forbids deleting, even a compromised gateOS cannot destroy existing backups. Systems
with the same host name need separate directories.

Restore it like any other backup: fetch the file from the server, then run `gatectl backup verify` and
`gatectl backup restore` with the passphrase.

Limits: the backup is encrypted but not signed. Whoever knows the public key from the system could plant a file of
their own; restore only files from a trusted place. Whoever is root on the system can try passphrases against the public
key; choose a long passphrase.

### Restoring on new hardware

1. Install gateOS with the same version of OpenBSD and the same product. gateOS and the product must not be older than
   on the saved system, otherwise update first. A system that is too old reports
   “unknown or insecure backup format” and changes nothing.
2. Copy the file to the device, for example with `scp`.
3. Check without changing anything: `gatectl -n backup restore gate1.gbk`
4. Restore. If the cards have other names, map them:

   ```sh
   gatectl backup restore gate1.gbk em0=ix0 em1=ix1
   ```

   Only network cards are assigned, not link aggregations or VLANs. A link aggregation gets the MAC address of its first
   card on the new device.

5. Restart, and check access, packet filter, product and certificates before the device takes over operation.

`gatectl` first decrypts and checks the whole file. If version, architecture, packages or cards do not match, it names
the reason and changes nothing. The previous state is saved and restored automatically on an error.
`gatectl backup rollback` restores it later as well.

The accounts come with their numbers from the backup. Files that are not part of the backup follow the name of their
account; files of an account that no longer exists afterwards go to root and lose setuid and setgid. Files of the new
system that are not part of the backup stay, including its logs.

**After a theft or if keys may have been copied**, put `-k` before the file name. SSH host keys and the web certificate
are then created anew. Also replace the CA of the TLS inspection in patchGate or the certificates of the TLS connections in syslogGate, and remove accounts and keys that were
withdrawn since the backup: the backup brings them back.

Restoring is deliberately possible only at the console or over SSH, not in the web interface.

## Updates

| What | From | Verified with |
|---|---|---|
| OpenBSD patches (`syspatch`) | mirror | keys of the OpenBSD project |
| Packages such as Squid (`pkg_add`) | mirror | keys of the OpenBSD project |
| Product | release by FROMIX | `/etc/signify/fromix-<product>-1.pub` |
| gateOS | release by FROMIX | `/etc/signify/fromix-gateos-1.pub` |

Create a backup before every update.

### At the console

```sh
gatectl show updates                                                 # installed versions
gatectl update check                                                 # what is available?
gatectl update system                                                # OpenBSD and packages
gatectl update product patchgate-openbsd-amd64.tar.gz SHA256.sig     # product
gatectl update product gateos-openbsd-amd64.tar.gz SHA256.sig        # gateOS
gatectl update rollback                                              # previous version
```

- **Order:** first the product, then gateOS. An older product may not understand the messages of a newer `gatectl`.
- Restart after new patches of the kernel. `syspatch -r` takes back a faulty patch.
- Before updating a product, the installation script saves the previous state and keeps the configuration. If the
  service does not run afterwards, `gatectl` restores the old state.
- `gatectl update rollback` returns to the previous version. For the product, changes made since the update are lost; for
  gateOS only programs and templates are affected. There is no automatic way back for packages.
- If the packet filter contains your own changes, the files stay as they are. The new version is placed next to them
  with the suffix `.gateos-new`; merge it by hand.
- Moving to a new version of OpenBSD is not part of these packages.

### In the web interface

The page for updates searches online or accepts uploaded files. Searching, downloading and checking do not change the
system. Only then does it show the plan with its texts and, after you enter the password, installs exactly the files
that were checked. At most the search is automatic, never the installation.

### Bill of materials of the software

`gatectl show sbom > sbom.json` creates a software bill of materials (SBOM) in the format CycloneDX 1.6. It names OpenBSD
with the installed patches, all packages, gateOS and the product with their Go modules, as they are installed on the
device. In the web interface, an administrator downloads it on the page “Updates”. With this file, a vulnerability
management tool can tell whether a report affects this device.

### Without internet access

Download the files on another computer and upload them in the web interface: for the product the archive and
`SHA256.sig`, for OpenBSD all missing `syspatch` files with `SHA256.sig`, for packages the `.tgz` files. Alternatively,
run an internal mirror and set it with `gatectl set mirror`.

## Troubleshooting

| Problem | Solution |
|---|---|
| Unreachable after a change | Wait 120 seconds, the change is taken back. Otherwise `gatectl rollback` at the console. |
| `gatectl` refuses a change because another one is waiting | `gatectl show` names it. Confirm it with `gatectl confirm` or take it back with `gatectl rollback`. |
| A new DNS, time or log server does not answer | After changes by hand, run `gatectl sync`. `tcpdump -nettr /var/log/pflog` shows blocked packets. |
| `confirm` is refused | Open a new SSH session with a terminal, for new sources from a permitted address. |
| A service does not run | `rcctl check SERVICE`, messages in `/var/log/messages` and `/var/log/daemon`. |
| Update or backup refused | Such a task is already running, or the first start is still installing patches. |
| The cluster reports a conflict | [Conflicts](#conflicts) |

### After a power failure

OpenBSD checks the file systems at the start and repairs common damage by itself. If a decision is needed, the start
stops with “Automatic file system check failed”. The system is then unreachable and can be repaired only at the console:

1. Press Enter to start the shell. The keyboard layout is English here.
2. Run `fsck -y`, then `fsck -p`. All file systems must report “clean”.
3. `reboot`. Then check services and rules, and restore the last backup if data was lost.

gateOS deliberately does not automate this, because `fsck -y` can discard files. Provide an uninterruptible power supply
and access to the console.

## Technology in detail

### How the installation works

The medium starts a ramdisk with the unmodified installation program of OpenBSD and the installer of gateOS. The latter
collects the values and writes a response file, as used by the automatic installation of OpenBSD. OpenBSD verifies the
original files with `signify`; if this fails, the installation is aborted. Then `gateos-config` writes the configuration
from the templates once and installs the product. During the installation the password of the administrator exists only
as a bcrypt hash, which is removed from the configuration file as soon as the accounts exist. root initially has the
same password but can use it only at the console, not over SSH.

### How changes are written

`gatectl` reads the native files, computes the new content and compares again immediately before writing whether anything
has changed. Each file is replaced atomically. Before that, the tools of OpenBSD check the new content, for example
`pfctl -n`, `unbound-checkconf`, `ntpd -n`, `snmpd -n` and `doas -C`.

For changes on probation, a detached watching process starts first, and only then is the change made. It does not depend
on the session and takes the change back even if the connection breaks. Its working state is in `/var/db/gatectl`. After
a restart, `gatectl boot` from `/etc/rc.local` takes the change back. `gatectl` recognises a new session by the login
time of the terminal in `utmp`.

### How the web interface gets its rights

The product service runs as its own user without root privileges. For system settings, `doas` permits it exactly one
call, with patchGate:

```text
permit nopass _patchgate as root cmd /usr/local/sbin/gatectl args web
```

`gatectl web` reads a single request of at most 64 KiB as JSON, checks the operation, the user and the values again and
answers in JSON. There is no way to arbitrary commands or files. patchGate also has narrow rules for controlling Squid
and the TLS inspection.

**Limit:** the operations include the management of administrator accounts. A completely compromised product service
could use them to create an account with root privileges. The password prompt and the audit log of the web interface do
not protect in this case, because they are part of the same service. Therefore send the logs to a separate server.

### How nodes are paired

1. The first node creates a random code of 12 characters (60 bits, without characters that are easily confused).
2. From it, both nodes derive two secrets with PBKDF2-HMAC-SHA-256 and 2,000,000 rounds: a one-time SSH key and a key
   for the proof of authenticity. The many rounds make guessing from recorded logins very expensive.
3. The second node logs in with the one-time key. The first one proves with an HMAC over its SSH host key that it knows
   the code. An attacker in between cannot do that. The code thus replaces the comparison of fingerprints.
4. Then both exchange permanent Ed25519 keys. The one-time access expires.

Each node has the account `_gatepair` with a locked password for the other one. Its key is valid only from the address
of the partner and starts only `gatectl` with a fixed argument. **Both nodes trust each other:** because administrator
accounts are transferred as well, whoever takes over one node completely also controls the other one.

### How the takeover works

Both nodes send CARP advertisements; if those of the master stop, the backup takes over. `net.inet.carp.preempt` is off,
so that a returning node does not take over again at once. After every start a node demotes itself (`carpdemote`) until
both states are equal. If the other one fails before that, it takes over anyway. If the addresses are spread over both
nodes after a short disturbance, the synchronisation brings them together within a minute.

### Format of the full backup

- encryption with AES-256-GCM in blocks of 64 KiB
- key from the passphrase with Argon2id (3 passes, 64 MiB, 4 threads, random salt of 16 bytes)
- Each block also authenticates the complete file header. The nonce contains a counter and an end marker, so truncated,
  swapped and modified blocks are detected.
- A manifest names the time, versions, packages and cards with role and MAC address.
- For the backup on another system the passphrase yields a key pair of ML-KEM-768 and X25519 (HPKE, RFC 9180). Every
  file gets its own key, which only the passphrase opens again.

The source code is in [`internal/sysbackup`](../internal/sysbackup).

### Trust in updates

FROMIX signs the checksums of every release with `signify`, the tool of OpenBSD. Each product has its own key. The
private key exists only on a separate signing computer, the public one is part of the system and of this
[repository](../keys). `gatectl` copies the files to a private directory, verifies the signature there and installs
exactly this copy. An update never replaces a key that is already present.

## Working by hand

gateOS does not prevent you from working with the tools of OpenBSD. For cases that `gatectl` refuses, we recommend this
procedure:

1. Work at the console, not over the network you are changing.
2. Save the originals with `cp -p` to a private directory (`umask 077`, `mktemp -d /root/change.XXXXXXXX`).
3. Edit a copy, compare it with `diff -u` and check it:

   | File | Check | Activation |
   |---|---|---|
   | `/etc/pf.conf`, `/etc/pf.d/*` | `pfctl -nf /etc/pf.conf` | `pfctl -f /etc/pf.conf` |
   | `/var/unbound/etc/unbound.N.conf` | `unbound-checkconf FILE` | `rcctl restart unbound_N` |
   | `/etc/ntpd.conf` | `ntpd -n` | `rcctl restart ntpd` |
   | `/etc/hostname.*` | compare with `ifconfig` | `sh /etc/netstart CARD` |

4. If a DNS, time, log or mail server has changed, run `gatectl sync` before restarting the service.
5. Check the effect with a new connection; otherwise copy the original back and load it again.

**Withdrawing access in an emergency:** the management sources are in two places, in the table `MGMT_HOSTS` in
`/etc/pf.conf` (SSH) and in the rule for port 8443 in `/etc/pf.d/patchgate.conf` (web interface). Remove the source from
both, load the rules and end existing connections with `pfctl -k ADDRESS`.

Deviations from the template have a price: `gatectl access` and moving roles then refuse the packet filter, and updates
only place new rules next to yours. Keep your own changes small and documented.

## Important files

| Path | Content |
|---|---|
| `/etc/hostname.*`, `/etc/mygate` | cards, routing domains, roles, routes |
| `/etc/pf.conf`, `/etc/pf.d/` | packet filter. Only `gatectl` writes `outbound.conf`, `pair.conf` and `snmp.conf` |
| `/var/unbound/etc/unbound.0.conf`, `unbound.1.conf` | resolver of each routing domain |
| `/etc/ntpd.conf`, `/etc/syslog.conf`, `/etc/snmpd.conf` | time, logs, SNMP |
| `/etc/gateos/system.conf`, `node.conf` | values of the installation. Later only the HTTP proxy is maintained there; changes of other values have no effect. |
| `/etc/gateos/roles` | cards of the roles |
| `/etc/gateos/templates/` | templates of the installed version |
| `/etc/gateos/backup.extra` | additional paths of the full backup |
| `/etc/gateos/offsite.json`, `offsite_key` | target of the backup on another system and the SSH key for it |
| `/etc/signify/` | public keys for updates |
| `/etc/rc.local` | steps at the start: first start, `gatectl boot`, access notes |
| `/var/db/gatectl/` | waiting and last change, keys of the cluster, state of the alarms (`watch.json`) |
| `/var/db/gateos-restore/`, `/var/backups/` | states before a restore and before updates |

## Limits

- **Without a product** there is no web interface and no cluster, see
  [With or without a product](#with-or-without-a-product).
- **amd64 only.**
- **IPv6 only beside IPv4** and only with static addresses, see [IPv6](#ipv6). The node link and the pairing of a
  cluster use IPv4.
- **Real hardware:** so far gateOS has been tested in virtual machines with BIOS and UEFI. Proof on physical devices is
  outstanding.
- **No encrypted disk**, see [Partitions](#partitions).
- **No DNSSEC validation** in the local resolver.
- **Proxy connections** do not survive a takeover in the cluster.
- **Buffered logs** of syslogGate stay on the node that received them until it can send again.
- **A completely compromised product service** can create administrator accounts, see
  [rights of the web interface](#how-the-web-interface-gets-its-rights).
- **No certification:** gateOS is certified neither by the BSI nor by any other body.
- **New OpenBSD versions:** there is no guided procedure for the upgrade yet.

gateOS is based on OpenBSD and is not affiliated with the OpenBSD project.
