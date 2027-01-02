# gateOS

[Deutsch](README.md) | **English**

**gateOS is a platform for security appliances based on OpenBSD.** In a few steps it turns a computer or a virtual
machine into a hardened gateway, and two of them into a highly available cluster: guided installation, one command
for administration, signed updates.

We developed gateOS at [FROMIX](https://www.fromix.de) as the common foundation of our Gate products for public
authorities, critical infrastructure and other operators of separated networks. They include
[patchGate](https://github.com/fromix-de/patchgate), a proxy that opens only approved update sources to isolated
systems, and [syslogGate](https://github.com/fromix-de/sysloggate), which accepts logs only from approved senders and
forwards them. gateOS can also be used without a product.

## What gateOS is for

OpenBSD has almost everything a secure network gateway needs: a packet filter, routing domains, CARP, OpenSSH,
signed updates. Building a system from it that a team can run reliably for years is still a lot of manual work.
gateOS takes over that work without hiding OpenBSD.

| Task | What gateOS does |
|---|---|
| Install | Guided installer in German or English, usable without internet access |
| Separate networks | Roles for management, clients and internet, management and services in separate routing domains |
| Harden | The packet filter blocks everything not explicitly allowed, outbound too, per service and account |
| Change remotely | Risky changes are on probation and are taken back after 120 seconds without a confirmation |
| Survive failures | Two nodes with shared addresses and synchronised configuration, paired with a code |
| Back up | One encrypted file for the whole system, restorable on replacement hardware |
| Update | gateOS, product, OpenBSD patches and packages, only after the signature is verified, also offline |
| Monitor | Syslog over UDP, TCP or TLS, read-only SNMPv3 |

## What it looks like

Adding a route over SSH. If the change cuts off your access, it is gone again after two minutes:

```text
# gatectl route add 10.9.0.0/16 192.0.2.7
change:        route 10.9.0.0/16 through 192.0.2.7 (rdomain 0)
file:          /etc/hostname.vio0
               + !route -qn add -inet 10.9.0.0/16 192.0.2.7
confirmation:  within 120 seconds, otherwise taken back

Apply? [y/N] y
active:        route 10.9.0.0/16 through 192.0.2.7 (rdomain 0)
until:         14:05:10, then taken back
to keep it:    open a new SSH session and run gatectl confirm there
```

Preparing a second node and then sharing the addresses:

```sh
gatectl ha add -l em3 gate2 mgmt=192.0.2.12 int=198.51.100.12 ext=203.0.113.12
gatectl ha share int=198.51.100.11 ext=203.0.113.11
```

## Architecture

```mermaid
flowchart LR
    C["Clients"] --> I
    A["Administration<br>SSH, HTTPS"] --> M
    subgraph G[gateOS]
        subgraph R1[Routing domain 1]
            I[INT] --- D["Product service"] --- E[EXT]
        end
        subgraph R0[Routing domain 0]
            M[MGMT] --- V["gatectl, SSH,<br>web interface"]
        end
    end
    E --> N[Internet]
```

- **OpenBSD** provides the kernel, the packet filter and the base services, unmodified and from the signed
  original files.
- **gateOS** provides the installer, the templates and the command `gatectl`. There is no configuration database of
  its own: `/etc/pf.conf`, `/etc/hostname.*` and the other OpenBSD files remain authoritative, and you can still
  edit them by hand.
- **The product** provides the actual service and the web interface. It runs without root privileges. It
  changes system settings only through a single call of `gatectl`, which validates every request itself.

## With or without a product

gateOS has an installation medium of its own without a product: a hardened system based on OpenBSD that you manage with
`gatectl` at the console and over SSH. The web interface and the cluster belong to the media with a product. See the
[manual](docs/MANUAL.md#with-or-without-a-product).

## Getting started

1. Provide a computer or virtual machine with an amd64 processor, 2 GB of memory and at least 11 GB of disk space.
   Three network cards are recommended.
2. Boot the installation medium and follow the installer. It erases the selected disk completely.
3. Log in with SSH or in the web interface and look at the state with `gatectl show`.

Ready-made media are available under [Releases](https://github.com/fromix-de/gateos/releases). Every step is described in the
[manual, chapter Installation](docs/MANUAL.md#installation).

## Documentation

| Document | Content |
|---|---|
| [Manual](docs/MANUAL.md) | installation, `gatectl`, network, packet filter, cluster, backup, updates and the technology behind them |
| [Handbuch](docs/HANDBUCH.md) | the same in German |
| `man gatectl` | complete command reference on the system ([source](system/usr/local/man/man8/gatectl.8)) |
| [Building and testing](docs/BAUEN.md) | for developers: building the medium and the update package (German) |
| [Release notes](release-notes/README.md) | scope and known limitations of each version |

## Open and verifiable

- The source code is available under the MIT licence, including the installer and the build scripts.
- gateOS sends no usage data and needs neither a cloud nor a vendor account.
- We [state limits](docs/MANUAL.md#limits) and untested points openly. The cluster has been tested in a lab with
  virtual machines; proof on real hardware is still outstanding.

## Support and contact

Introduction, operation and questions about the security concept: [www.fromix.de](https://www.fromix.de). Please
report errors and wishes as an [issue](https://github.com/fromix-de/gateos/issues), but vulnerabilities
confidentially, see the [security policy](SECURITY.md#security-policy).

## License

[MIT](LICENSE). gateOS is based on OpenBSD and is not affiliated with the OpenBSD project.
