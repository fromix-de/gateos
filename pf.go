// Package gateos holds the installer templates and the product profiles for
// gatectl, which checks the files of a system against them.
package gateos

import "embed"

//go:embed templates/etc/pf.conf
var PFTemplate string

//go:embed templates/etc/pf.d/outbound.conf
var OutboundTemplate string

//go:embed templates/etc/pf.d/pair.conf
var PairTemplate string

//go:embed templates/etc/pf.d/snmp.conf
var SNMPTemplate string

// Profiles holds profiles/<name> with extension.conf and the packet filter
// file templates/etc/pf.d/<name>.conf (package internal/profile).
//
//go:embed profiles/*/extension.conf profiles/*/templates/etc/pf.d/*.conf
var Profiles embed.FS
