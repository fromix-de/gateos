package update

import (
	"bytes"
	"errors"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/libgate/sbom"
)

// Bill returns the bill of materials of the installed software as it is
// now: base system with its patches, packages, gateOS and the product. It is
// read from the system and not from a release, so it stays right after
// updates.
func Bill() (string, error) {
	p, err := profile.Installed()
	if err != nil {
		return "", err
	}
	release, err := command.Run(queryTime, "/usr/bin/uname", "-r")
	if err != nil {
		return "", err
	}
	patches, err := command.Run(queryTime, "/usr/sbin/syspatch", "-l")
	if err != nil {
		return "", err
	}
	list, err := command.Run(queryTime, "/usr/sbin/pkg_info", "-q")
	if err != nil {
		return "", err
	}
	system := sbom.Component{Type: sbom.Firmware, Name: p.Title() + " system", Creator: sbom.Creator,
		License: "LicenseRef-fromix-collection", Complete: true,
		Parts: []sbom.Component{sbom.Base(release, strings.Fields(patches))}}
	for name := range strings.FieldsSeq(list) {
		c, err := sbom.Package(name, release)
		if err != nil && !errors.Is(err, sbom.ErrLicense) {
			return "", err
		}
		if err != nil {
			// Installed by the operator, or new since this version.
			c.Properties = append(c.Properties, [2]string{"fromix:license", "not recorded"})
		}
		system.Parts = append(system.Parts, c)
	}
	programs := [][2]string{{"gateOS", gatectlBin}}
	system.Version = productVersion(profile.Base)
	if p.HasProduct() {
		programs = append(programs, [2]string{p.Title(), "/usr/local/bin/" + p.Name})
		system.Version = productVersion(p.Name)
	}
	for i, program := range programs {
		name := profile.Base
		if i > 0 {
			name = p.Name
		}
		version := productVersion(name)
		if version == "?" {
			return "", gatectl.Errorf("the version of %s is not known", program[0])
		}
		c, err := sbom.Program(program[1], program[0], version)
		if err != nil {
			return "", err
		}
		system.Parts = append(system.Parts, c)
	}
	var out bytes.Buffer
	if err := sbom.Write(&out, system, time.Now()); err != nil {
		return "", err
	}
	return out.String(), nil
}
