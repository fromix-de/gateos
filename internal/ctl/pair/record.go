package pair

import (
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/ctl/sysset"
	"github.com/fromix-de/libgate/pairstate"
)

// Phases of a pair on a node.
const (
	phaseWaiting = "waiting" // first node: a code is open
	phaseJoined  = "joined"  // keys exchanged, no contact with them yet
	phasePaired  = "paired"
)

// Validity is how long a code can be used.
const Validity = 2 * time.Hour

// record is what a node knows about the pair.
type record struct {
	Phase     string    `json:"phase"`
	First     bool      `json:"first"`            // this node had the configuration
	Partner   string    `json:"partner"`          // host name
	Address   string    `json:"address"`          // of the partner, for the exchange
	Link      string    `json:"link,omitempty"`   // card between the nodes
	Expires   time.Time `json:"expires,omitzero"` // of the code
	Proof     []byte    `json:"proof,omitempty"`  // key of the proof while a code is open
	Node      []string  `json:"node,omitempty"`   // name=address of the cards of the partner while a code is open
	HostKey   string    `json:"host_key,omitempty"`
	PublicKey string    `json:"public_key,omitempty"`

	Contact time.Time `json:"contact,omitzero"` // last contact in either direction
	Synced  time.Time `json:"synced,omitzero"`  // last time both states were equal
	State   string    `json:"state,omitempty"`  // checksum both had then
	Secrets string    `json:"secrets,omitempty"`
	Result  string    `json:"result,omitempty"`
	Error   string    `json:"error,omitempty"`

	// Shared addresses and the role of this node, see observe.
	Shared        []string  `json:"shared,omitempty"`
	Active        bool      `json:"active,omitempty"`
	Since         time.Time `json:"since,omitzero"`
	Stale         time.Time `json:"stale,omitzero"`
	Both          bool      `json:"both,omitempty"`
	Held          bool      `json:"held,omitempty"`
	Prefer        string    `json:"prefer,omitempty"` // side of the preferred master, empty without one
	Wait          int       `json:"wait,omitempty"`   // minutes the nodes have to be equal before its return
	Stay          bool      `json:"stay,omitempty"`   // preferred, but an administrator chose the partner
	Ready         time.Time `json:"ready,omitzero"`   // since when this node could take the addresses back
	PartnerActive bool      `json:"partner_active,omitempty"`
	PartnerHeld   bool      `json:"partner_held,omitempty"`
	Management    string    `json:"management,omitempty"` // address of the partner for the administration

	// Groups of system settings, see settings.go.
	Open       []string `json:"open,omitempty"`
	Different  []string `json:"different,omitempty"`
	Unreadable []string `json:"unreadable,omitempty"`
}

func (r *record) open(now time.Time) bool {
	return r.Phase == phaseWaiting && now.Before(r.Expires)
}

// joined replaces the open code with the lasting keys.
func (r *record) joined(hostKey, publicKey string) {
	r.Phase, r.HostKey, r.PublicKey = phaseJoined, hostKey, publicKey
	r.Expires, r.Proof, r.Node = time.Time{}, nil, nil
}

// compared notes a comparison with the partner.
func (r *record) compared(result string, mine, theirs status, now time.Time) {
	r.Phase, r.Contact, r.Result, r.Error = phasePaired, now, result, ""
	if result == resultSame {
		r.Synced, r.State, r.Secrets = now, mine.Head.Checksum, mine.Secrets
	}
	r.met(theirs)
	for _, c := range theirs.Cards {
		if name, address, ok := strings.Cut(c, "="); ok && (name == "mgmt" || name == "all") {
			if ip, err := nodeAddress(address); err == nil {
				r.Management = ip.String()
			}
		}
	}
	r.Different, r.Unreadable = nil, nil
	if sameVersions(mine, theirs) {
		r.Different, r.Unreadable = differences(mine, theirs)
	}
}

// met notes what the partner says about itself.
func (r *record) met(theirs status) {
	r.PartnerActive, r.PartnerHeld = theirs.Active, theirs.Held
	if sysset.ValidHost(theirs.Host) == nil {
		r.Partner = theirs.Host // follows a new host name
	}
}

// preferred is the host name of the preferred master, empty without one.
func (r *record) preferred(node string) string {
	return map[string]string{preferLocal: node, preferPartner: r.Partner}[r.Prefer]
}

// contacted notes a comparison that the partner started. The partner acts on
// a difference; until it has done so, this node knows only the relation.
func (r *record) contacted(mine, theirs status, now time.Time) {
	result := string(pairstate.Compare(mine.Head, theirs.Head))
	if !sameVersions(mine, theirs) {
		result = resultVersion
	} else if result == resultSame && mine.Secrets != theirs.Secrets {
		result = string(pairstate.LocalNewer)
		if r.Secrets == mine.Secrets {
			result = string(pairstate.PartnerNewer)
		} else if r.Secrets != theirs.Secrets {
			result = resultConflict
		}
	}
	r.compared(result, mine, theirs, now)
}

// status is the record for the product and its web interface.
func (r *record) status(node string, now time.Time) pairstate.Status {
	return pairstate.Status{
		Node: node, Partner: r.Partner, Management: r.Management, Paired: r.Phase == phasePaired,
		Shared: r.Shared, Active: r.Active, Since: r.Since, Preferred: r.preferred(node), Stay: r.Stay, Held: r.Held, Both: r.Both, Stale: r.Stale,
		Contact: r.Contact, Synced: r.Synced, Result: r.Result, Error: r.Error,
		Open: r.Open, Different: r.Different, Unreadable: r.Unreadable, Updated: now,
	}
}

// stage is a finished exchange of keys that still has to be applied on the
// second node. It is kept in a file, so that a restart continues it.
type stage struct {
	Welcome welcome `json:"welcome"`
	Address string  `json:"address"` // of the first node
	Link    string  `json:"link,omitempty"`
	HostKey string  `json:"host_key"`
}

// order is the file the installer leaves for the first start of a second
// node.
type order struct{ link, address, code string }

var cardName = regexp.MustCompile(`^[a-z]+[0-9]+$`)

func parseOrder(text string) (order, error) {
	v := parseConf(text)
	o := order{v["LINK"], v["ADDRESS"], v["CODE"]}
	if o.link != "" {
		if !cardName.MatchString(o.link) || o.address != "" {
			return o, errors.New("invalid card between the nodes")
		}
		o.address = linkFirst
	}
	_, err := nodeAddress(o.address)
	return o, err
}
