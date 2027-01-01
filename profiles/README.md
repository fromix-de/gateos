# Product profiles

Every installation medium contains exactly one profile. The profile is the only
place where gateOS knows something about a product; the installer and `gatectl`
read it. `gateos` is the profile of a system without a product.

| File | Purpose |
|---|---|
| `extension.conf` | Description, see below |
| `install` | Installs the product bundle; only with a product |
| `access.de`, `access.en` | Access notes on the console; optional |
| `templates/etc/pf.d/<name>.conf` | Packet filter rules, always present |

By convention a product `<name>` uses the service `/etc/rc.d/<name>`, the
account `_<name>`, the program `/usr/local/bin/<name>`, the data directory
`/var/db/<name>`, the configuration `/etc/<name>/config.yaml` and the update
key `fromix-<name>-1`.

`extension.conf` contains only lines `NAME='value'` and comments, so that
`ksh(1)` and `gatectl` read the same file.

| Name | Meaning |
|---|---|
| `TITLE` | Name shown to people |
| `PACKAGES` | OpenBSD packages for the medium, without their dependencies |
| `ACL_ROLE`, `ACL_LABEL_de`, `ACL_LABEL_en` | Sources of the clients, asked by the installer, `@<NAME>_ACL@` in the rules; the network of the role is the default |
| `ACL_PORT` | Port shown for the address of the clients |
| `PARENT_LABEL_de`, `PARENT_LABEL_en` | Parent proxy, asked by the installer |
| `SERVICES` | Further services of the product, stopped during a restore |
| `DOMAIN_SERVICES` | Those of them that run in the routing domain of the clients |
| `LISTEN_FILE`, `LISTEN_SECTION` | Squid file with `http_port` and the section of `config.yaml` with the same address; both follow an address change |
| `INVENTORY` | Files for the system documentation |
| `UPDATE_ENV` | Environment of `install.sh` during an update |
| `PAIR_SECRET_DIR`, `PAIR_SECRET_USER`, `PAIR_SECRETS` | Private files both nodes of a pair need, with their reader |
| `PAIR_RELOAD`, `PAIR_RELOAD_INPUT` | Arguments and input of the product program after these files changed |
