package pair

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fromix-de/gateos/internal/sshclient"
	"io"
	"slices"

	"github.com/fromix-de/libgate/pairstate"
)

// Operations. The one-time key allows the first two, the key of the partner
// the others.
const (
	opOffer   = "offer"   // proof over the host key; the request carries nothing
	opJoin    = "join"    // exchange of the lasting keys, uses up the code
	opStatus  = "status"  // compare
	opState   = "state"   // read the state
	opSecrets = "secrets" // read the private files
	opAdopt   = "adopt"   // replace state and private files
	opLeave   = "leave"   // the pair ends
	opRead    = "read"    // read a group of system settings
	opApply   = "apply"   // apply a group of system settings
	opConfirm = "confirm" // keep an applied group that waits for it
	opReady   = "ready"   // compete for the addresses without a comparison
	opYield   = "yield"   // hand the shared addresses to the asking node
	opPrefer  = "prefer"  // note the preferred master
)

// maxMessage limits a request or an answer: a state and the private files.
const maxMessage = pairstate.MaxBytes + 4<<20

type request struct {
	Op     string       `json:"op"`
	Join   *joinRequest `json:"join,omitempty"`
	Status *status      `json:"status,omitempty"` // of the asking node
	Adopt  *adoption    `json:"adopt,omitempty"`

	Setting *setting `json:"setting,omitempty"`
	Token   string   `json:"token,omitempty"`
	Prefer  string   `json:"prefer,omitempty"` // side as the receiver sees it
	Wait    int      `json:"wait,omitempty"`   // see record
	Force   bool     `json:"force,omitempty"`  // yield with different states
}

type joinRequest struct {
	HostKey   string   `json:"host_key"`
	PublicKey string   `json:"public_key"`
	Cards     []string `json:"cards"` // see offered
}

// welcome is what the second node receives.
type welcome struct {
	Name       string   `json:"name"`       // of the first node
	PublicKey  string   `json:"public_key"` // of the first node
	SystemConf string   `json:"system_conf"`
	Secrets    []secret `json:"secrets,omitempty"`
}

type answer struct {
	Error    string              `json:"error,omitempty"`
	Proof    []byte              `json:"proof,omitempty"`
	Welcome  *welcome            `json:"welcome,omitempty"`
	Status   *status             `json:"status,omitempty"`
	Document *pairstate.Document `json:"document,omitempty"`
	Secrets  []secret            `json:"secrets,omitempty"`
	Setting  *setting            `json:"setting,omitempty"`
	Token    string              `json:"token,omitempty"` // of a change to confirm
}

// server answers the other node.
type server struct {
	offer   func() ([]byte, error)
	join    func(joinRequest) (*welcome, error)
	local   side
	contact func(mine, theirs status) error
	leave   func() error
	read    func(name string) (setting, error)
	apply   func(setting) (token string, err error)
	confirm func(token string) error
	ready   func() error
	yield   func(force bool) error
	prefer  func(side string, wait int) error
}

// serve answers one request with the operations of the argument. It fails
// only when no answer can be written.
func (s server) serve(argument string, in io.Reader, out io.Writer) error {
	a, err := s.handle(argument, in)
	if err != nil {
		a = answer{Error: err.Error()}
	}
	return json.NewEncoder(out).Encode(a)
}

func (s server) handle(argument string, in io.Reader) (answer, error) {
	var r request
	if err := decode(in, &r); err != nil {
		return answer{}, err
	}
	allowed := map[string][]string{
		Pairing: {opOffer, opJoin},
		Serve:   {opStatus, opState, opSecrets, opAdopt, opLeave, opRead, opApply, opConfirm, opReady, opYield, opPrefer},
	}
	if !slices.Contains(allowed[argument], r.Op) {
		return answer{}, fmt.Errorf("operation %.20q is not allowed", r.Op)
	}
	switch r.Op {
	case opOffer:
		proof, err := s.offer()
		return answer{Proof: proof}, err
	case opJoin:
		if r.Join == nil {
			break
		}
		w, err := s.join(*r.Join)
		return answer{Welcome: w}, err
	case opStatus:
		if r.Status == nil {
			break
		}
		mine, err := s.local.Status()
		if err == nil {
			err = s.contact(mine, *r.Status)
		}
		return answer{Status: &mine}, err
	case opState:
		document, err := s.local.State()
		return answer{Document: &document}, err
	case opSecrets:
		files, err := s.local.Secrets()
		return answer{Secrets: files}, err
	case opAdopt:
		if r.Adopt == nil {
			break
		}
		return answer{}, s.local.Adopt(*r.Adopt)
	case opLeave:
		return answer{}, s.leave()
	case opRead:
		if r.Setting == nil {
			break
		}
		v, err := s.read(r.Setting.Name)
		return answer{Setting: &v}, err
	case opApply:
		if r.Setting == nil {
			break
		}
		token, err := s.apply(*r.Setting)
		return answer{Token: token}, err
	case opConfirm:
		return answer{}, s.confirm(r.Token)
	case opReady:
		return answer{}, s.ready()
	case opYield:
		return answer{}, s.yield(r.Force)
	case opPrefer:
		return answer{}, s.prefer(r.Prefer, r.Wait)
	}
	return answer{}, errors.New("incomplete request")
}

func decode(in io.Reader, target any) error {
	data, err := io.ReadAll(io.LimitReader(in, maxMessage+1))
	if err != nil {
		return err
	}
	if len(data) > maxMessage {
		return errors.New("the message is too large")
	}
	return json.Unmarshal(data, target)
}

// remote is the state of the partner, reached over ssh.
type remote struct {
	call func(request) (answer, error)
	mine func() (status, error) // of this node, told with every comparison
}

func (r remote) ask(q request) (answer, error) {
	a, err := r.call(q)
	if err == nil && a.Error != "" {
		// Shown on this node, so no control characters.
		err = fmt.Errorf("the partner refuses: %s", sshclient.Printable(a.Error))
	}
	return a, err
}

// sshProblem is the reason ssh(1) gives. Its warning about another host key
// does not tell what this means for a pair.
func sshProblem(s string) string {
	if sshclient.OtherHostKey(s) {
		return "another host key than at the pairing; was the partner installed anew or replaced?"
	}
	return sshclient.Printable(s)
}

func (r remote) Status() (status, error) {
	mine, err := r.mine()
	if err != nil {
		return status{}, err
	}
	a, err := r.ask(request{Op: opStatus, Status: &mine})
	if err == nil && a.Status == nil {
		err = errors.New("the partner sent no status")
	}
	if err != nil {
		return status{}, err
	}
	return *a.Status, nil
}

// State reads the state and checks it like a file of this node.
func (r remote) State() (pairstate.Document, error) {
	a, err := r.ask(request{Op: opState})
	if err == nil && a.Document == nil {
		err = errors.New("the partner sent no state")
	}
	if err != nil {
		return pairstate.Document{}, err
	}
	data, err := a.Document.Encode()
	if err != nil {
		return pairstate.Document{}, err
	}
	return pairstate.Decode(data)
}

func (r remote) Secrets() ([]secret, error) {
	a, err := r.ask(request{Op: opSecrets})
	return a.Secrets, err
}

func (r remote) Adopt(a adoption) error {
	_, err := r.ask(request{Op: opAdopt, Adopt: &a})
	return err
}
