package pair

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/fromix-de/libgate/pairstate"
)

// secret is a private file of the product that is not part of its state,
// such as the CA of the TLS inspection.
type secret struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// digest identifies a set of secrets.
func digest(list []secret) string {
	list = slices.SortedFunc(slices.Values(list), func(a, b secret) int { return strings.Compare(a.Name, b.Name) })
	h := sha256.New()
	for _, s := range list {
		sum := sha256.Sum256(s.Data)
		fmt.Fprintf(h, "%q %x\n", s.Name, sum)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// status is what the nodes compare.
type status struct {
	Head    pairstate.Head `json:"head"`
	Secrets string         `json:"secrets"` // digest

	Host   string            `json:"host"`
	System string            `json:"system"` // version of gatectl
	Cards  []string          `json:"cards"`  // see offered
	Groups map[string]string `json:"groups"` // digests of the system settings
	Open   []string          `json:"open"`   // groups not sent yet
	Active bool              `json:"active"` // serves the shared addresses
	Held   bool              `json:"held"`   // held back since its start
}

// sameVersions reports whether both nodes run the same versions. Different
// ones may not understand each other's settings.
func sameVersions(a, b status) bool {
	return a.Head.Product == b.Head.Product && a.Head.Version == b.Head.Version && a.System == b.System
}

// adoption replaces the state, the secrets or both, completely or not.
type adoption struct {
	State   *pairstate.Request `json:"state,omitempty"`
	Secrets *secretChange      `json:"secrets,omitempty"`
}

type secretChange struct {
	Replaces string   `json:"replaces"` // digest of the files compared
	Files    []secret `json:"files"`
}

// side is the product state of one node.
type side interface {
	Status() (status, error)
	State() (pairstate.Document, error)
	Secrets() ([]secret, error)
	Adopt(adoption) error
}

// Results of a comparison besides the relations of pairstate.
const (
	resultSame     = string(pairstate.Same)
	resultConflict = string(pairstate.Conflict)
	resultVersion  = "version" // different products or versions
)

// The sides an administrator can prefer, in a conflict or as the master.
const (
	preferLocal   = "local"
	preferPartner = "partner"
)

// compared is the result of synchronize.
type compared struct {
	result  string
	status  status // of this node afterwards
	partner status
	adopted string // side that received something
}

// synchronize compares both nodes and lets the one with the older state
// adopt the other one. base is the digest of the secrets both had last; it
// tells which side changed them. If both sides changed, nothing happens
// unless prefer names the side that counts.
func synchronize(local, partner side, base, prefer string) (compared, error) {
	mine, err := local.Status()
	if err != nil {
		return compared{}, fmt.Errorf("this node: %w", err)
	}
	theirs, err := partner.Status()
	if err != nil {
		return compared{}, err
	}
	out := compared{result: resultVersion, status: mine, partner: theirs}
	if !sameVersions(mine, theirs) {
		return out, nil
	}
	state := pairstate.Compare(mine.Head, theirs.Head)
	if state == pairstate.Conflict {
		state = preferred(prefer)
	}
	secrets := pairstate.Same
	if mine.Secrets != theirs.Secrets {
		switch {
		case base == mine.Secrets:
			secrets = pairstate.PartnerNewer
		case base == theirs.Secrets:
			secrets = pairstate.LocalNewer
		case prefer != "":
			secrets = preferred(prefer)
		default:
			// Both changed them, or nobody knows: they belong to the state.
			if secrets = state; state == pairstate.Same {
				secrets = pairstate.Conflict
			}
		}
	}
	if state == pairstate.Conflict || secrets == pairstate.Conflict {
		out.result = resultConflict
		return out, nil
	}
	for _, d := range []struct {
		relation pairstate.Relation
		name     string
		from, to side
		old      status
	}{
		{pairstate.PartnerNewer, preferLocal, partner, local, mine},
		{pairstate.LocalNewer, preferPartner, local, partner, theirs},
	} {
		var a adoption
		if secrets == d.relation {
			files, err := d.from.Secrets()
			if err != nil {
				return out, err
			}
			a.Secrets = &secretChange{Replaces: d.old.Secrets, Files: files}
		}
		if state == d.relation {
			document, err := d.from.State()
			if err != nil {
				return out, err
			}
			a.State = &pairstate.Request{Replaces: d.old.Head.Checksum, State: document}
		}
		if a.State == nil && a.Secrets == nil {
			continue
		}
		if err := d.to.Adopt(a); err != nil {
			return out, fmt.Errorf("state not adopted by the %s node: %w", d.name, err)
		}
		out.adopted = d.name
	}
	if out.adopted != "" {
		if mine, err = local.Status(); err == nil {
			theirs, err = partner.Status()
		}
		if err != nil {
			return out, err
		}
		if mine.Secrets != theirs.Secrets || pairstate.Compare(mine.Head, theirs.Head) != pairstate.Same {
			return out, errors.New("the state changed during the comparison, it is repeated")
		}
	}
	out.result, out.status, out.partner = resultSame, mine, theirs
	return out, nil
}

func preferred(prefer string) pairstate.Relation {
	switch prefer {
	case preferLocal:
		return pairstate.LocalNewer
	case preferPartner:
		return pairstate.PartnerNewer
	}
	return pairstate.Conflict
}
