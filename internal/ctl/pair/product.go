package pair

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/fromix-de/libgate/atomicfile"
	"github.com/fromix-de/libgate/pairstate"
	"github.com/fromix-de/libgate/rootfile"
)

// product is the local side: the exchange directory of the product service
// and its private files. The directories in it belong to the service, so
// every access stays below them (os.Root).
type product struct {
	data       string   // directory of the service, in a directory of root
	exchange   string   // name of the exchange directory in data
	uid, gid   int      // of the service
	secretDir  string   // belongs to root
	secrets    []string // files in it, at most one directory deep
	secretGID  int      // group of a new directory
	secretUID  int      // reader of the private files
	section    string   // of config with the address of the clients
	config     string   // configuration file, belongs to root
	settings   string   // settings file of the service
	reload     func() error
	wait, poll time.Duration
}

const maxSecretSize = 256 << 10

func (p product) open() (*os.Root, error) {
	data, err := os.OpenRoot(p.data)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	return data.OpenRoot(p.exchange)
}

// create makes the exchange directory; the service then writes its state.
func (p product) create() error {
	data, err := os.OpenRoot(p.data)
	if err != nil {
		return err
	}
	defer data.Close()
	if err = data.Mkdir(p.exchange, 0700); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil
		}
		return err
	}
	return p.own(data, p.exchange)
}

func (p product) own(root *os.Root, name string) error {
	if !rootfile.RunningAsRoot() {
		return nil
	}
	return root.Lchown(name, p.uid, p.gid)
}

// remove ends the exchange.
func (p product) remove() error {
	data, err := os.OpenRoot(p.data)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer data.Close()
	return data.RemoveAll(p.exchange)
}

// readIn reads a file in the folder of the service, which could put anything
// there, also a FIFO that never gets an end.
func readIn(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|rootfile.Nonblock, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Checked on the open file: its owner could replace it in between.
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.Join(err, fmt.Errorf("%s is not a regular file", name))
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("%s is too large", name)
	}
	return data, err
}

// State reads the state the service has written.
func (p product) State() (pairstate.Document, error) {
	root, err := p.open()
	if err != nil {
		return pairstate.Document{}, err
	}
	defer root.Close()
	data, err := readIn(root, pairstate.StateFile, pairstate.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return pairstate.Document{}, errors.New("the product has not written its state yet, is its service running?")
	}
	if err != nil {
		return pairstate.Document{}, err
	}
	return pairstate.Decode(data)
}

func (p product) Status() (status, error) {
	document, err := p.State()
	if err != nil {
		return status{}, err
	}
	files, err := p.Secrets()
	return status{Head: document.Head(), Secrets: digest(files)}, err
}

// Secrets reads the private files that exist.
func (p product) Secrets() ([]secret, error) {
	var out []secret
	for _, name := range p.secrets {
		data, err := rootfile.ReadLimited(filepath.Join(p.secretDir, name), maxSecretSize)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, secret{name, data})
	}
	return out, nil
}

// writeSecrets replaces the private files.
func (p product) writeSecrets(list []secret) error {
	files := map[string][]byte{}
	for _, s := range list {
		if _, twice := files[s.Name]; twice || !slices.Contains(p.secrets, s.Name) || len(s.Data) > maxSecretSize {
			return fmt.Errorf("invalid private file %q", s.Name)
		}
		files[s.Name] = s.Data
	}
	for _, name := range p.secrets {
		path := filepath.Join(p.secretDir, name)
		data, present := files[name]
		if !present {
			if err := ignoreMissing(os.Remove(path)); err != nil {
				return err
			}
			continue
		}
		if err := p.makeDirs(filepath.Dir(path)); err != nil {
			return err
		}
		if err := atomicfile.WriteOwned(path, data, 0400, p.secretUID, p.secretGID); err != nil {
			return err
		}
	}
	return nil
}

func (p product) makeDirs(dir string) error {
	for _, d := range []string{p.secretDir, dir} {
		if err := os.Mkdir(d, 0750); errors.Is(err, fs.ErrExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := rootfile.Chown(d, os.Geteuid(), p.secretGID); err != nil { // root
			return err
		}
	}
	return nil
}

// Adopt installs the private files and lets the service adopt the state. If
// the service refuses it, the previous files come back.
func (p product) Adopt(a adoption) error {
	var old []secret
	if a.Secrets != nil {
		var err error
		if old, err = p.Secrets(); err != nil {
			return err
		}
		if digest(old) != a.Secrets.Replaces {
			return pairstate.ErrLocalChanged
		}
		if err = p.writeSecrets(a.Secrets.Files); err != nil {
			return errors.Join(err, p.writeSecrets(old))
		}
	}
	if a.State != nil {
		if adopted, err := p.request(*a.State); err != nil {
			// A stored state belongs to the new files.
			if a.Secrets != nil && !adopted {
				err = errors.Join(err, p.writeSecrets(old))
			}
			return err
		}
	}
	if a.Secrets != nil {
		return p.reload()
	}
	return nil
}

// request hands a state to the service and waits for its result.
func (p product) request(r pairstate.Request) (adopted bool, err error) {
	data, err := json.Marshal(r)
	if err != nil {
		return false, err
	}
	root, err := p.open()
	if err != nil {
		return false, err
	}
	defer root.Close()
	if err = root.Remove(pairstate.ResultFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if err = p.write(root, pairstate.RequestFile, data); err != nil {
		return false, err
	}
	for end := time.Now().Add(p.wait); time.Now().Before(end); time.Sleep(p.poll) {
		answer, err := readIn(root, pairstate.ResultFile, 64<<10)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		var result pairstate.Result
		if err = json.Unmarshal(answer, &result); err != nil {
			return false, err
		}
		if result.Checksum != r.State.Checksum {
			continue
		}
		if result.Error != "" {
			return result.Adopted, errors.New(result.Error)
		}
		return result.Adopted, nil
	}
	// The service may still take the request; it then replaces the state
	// only if nothing has changed.
	return false, errors.Join(errors.New("the product did not answer, is its service running?"), ignoreMissing(root.Remove(pairstate.RequestFile)))
}

// write replaces a file of the exchange directory for the service.
func (p product) write(root *os.Root, name string, data []byte) error {
	temporary := "." + name
	if err := root.Remove(temporary); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = p.own(root, temporary); err != nil {
		return err
	}
	return root.Rename(temporary, name)
}

// tell hands the status of the pair to the service.
func (p product) tell(s pairstate.Status) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	root, err := p.open()
	if err != nil {
		return err
	}
	defer root.Close()
	return p.write(root, pairstate.StatusFile, data)
}

// bind enters the addresses of the cards in the configuration of the product
// and in the settings the service has stored. The service must not run.
func (p product) bind(list []card) error {
	data, err := os.ReadFile(p.config)
	if err != nil {
		return err
	}
	if next := bindTo(string(data), p.section, list); next != string(data) {
		if err = atomicfile.WriteOwned(p.config, []byte(next), 0640, 0, p.gid); err != nil {
			return err
		}
	}
	root, err := os.OpenRoot(filepath.Dir(p.settings))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	name := filepath.Base(p.settings)
	if data, err = readIn(root, name, 1<<20); err != nil {
		return ignoreMissing(err) // written at the first start
	}
	if next := bindTo(string(data), p.section, list); next != string(data) {
		return p.write(root, name, []byte(next))
	}
	return nil
}

func ignoreMissing(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
