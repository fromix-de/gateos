//go:build openbsd

package accounts

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/libgate/gatectl"
)

func managed(k Kind) ([]string, error) {
	f, err := os.Open("/etc/group")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	list, ok := members(f, k.Group)
	if !ok {
		return nil, gatectl.Errorf("group %s is missing, check the installation", k.Group)
	}
	return list, nil
}

func isManaged(k Kind, name string) (bool, error) {
	list, err := managed(k)
	if err != nil {
		return false, err
	}
	if slices.Contains(list, name) {
		return true, nil
	}
	return false, nil
}

// List returns the managed accounts with their keys, without hashes.
func List(k Kind) ([]gatectl.Account, error) {
	names, err := managed(k)
	if err != nil {
		return nil, err
	}
	var out []gatectl.Account
	for _, name := range names {
		if ValidName(name) != nil {
			continue
		}
		a := gatectl.Account{Name: name, Present: true}
		if u, err := user.Lookup(name); err == nil {
			if text, _, err := change.ReadText(filepath.Join(u.HomeDir, ".ssh", "authorized_keys")); err == nil {
				for line := range strings.SplitSeq(text, "\n") {
					if key, err := NormalizeKey(line); err == nil {
						a.Keys = append(a.Keys, key)
					}
				}
			}
		}
		out = append(out, a)
	}
	return out, nil
}

// limit for one of the tools; userdel removes the files of the account too.
const limit = 30 * time.Second

// checkKeys validates every key with ssh-keygen; RSA keys need 3072 bits.
func checkKeys(keys []string) ([]string, error) {
	dir, err := os.MkdirTemp("", "gatectl-keys-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	var out []string
	for i, raw := range keys {
		key, err := NormalizeKey(raw)
		if err != nil {
			return nil, err
		}
		path := filepath.Join(dir, strconv.Itoa(i)+".pub")
		if err = os.WriteFile(path, []byte(key+"\n"), 0600); err != nil {
			return nil, err
		}
		info, err := command.Output(limit, "/usr/bin/ssh-keygen", "-l", "-f", path)
		if err != nil {
			return nil, gatectl.Errorf("SSH key %d is invalid", i+1)
		}
		fields := strings.Fields(info)
		if strings.HasPrefix(key, "ssh-rsa ") {
			if bits, e := strconv.Atoi(fields[0]); e != nil || bits < 3072 {
				return nil, gatectl.Errorf("RSA key %d is too short, at least 3072 bits are required", i+1)
			}
		}
		out = append(out, key)
	}
	return out, nil
}

// writeKeys replaces ~/.ssh/authorized_keys of the account atomically.
func writeKeys(u *user.User, keys []string) error {
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	// The account may change its directories at any time. Everything goes
	// through opened directories, so that no link leads out of its home.
	home, err := openOwned(u.HomeDir, uid)
	if err != nil {
		return err
	}
	defer home.Close()
	created := home.Mkdir(".ssh", 0700)
	if created != nil && !errors.Is(created, os.ErrExist) {
		return created
	}
	dir, err := home.OpenRoot(".ssh")
	if err != nil {
		return err
	}
	defer dir.Close()
	if created == nil {
		if err = dir.Chown(".", uid, gid); err != nil {
			return err
		}
	}
	if err = checkOwner(dir, uid); err != nil {
		return err
	}
	const next = ".authorized_keys.gatectl"
	if err = dir.Remove(next); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := dir.OpenFile(next, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(authorizedKeys(keys))
	err = errors.Join(err, f.Chown(uid, gid), f.Chmod(0600), f.Sync(), f.Close())
	if err == nil {
		err = dir.Rename(next, "authorized_keys")
	}
	if err != nil {
		return errors.Join(err, dir.Remove(next))
	}
	entries, err := dir.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(entries.Sync(), entries.Close())
}

// openOwned opens a directory that belongs to the account.
func openOwned(path string, uid int) (*os.Root, error) {
	dir, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	if err = checkOwner(dir, uid); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func checkOwner(dir *os.Root, uid int) error {
	info, err := dir.Stat(".")
	if err != nil {
		return err
	}
	if st := info.Sys().(*syscall.Stat_t); !info.IsDir() || int(st.Uid) != uid {
		return gatectl.Errorf("%s does not belong to the account, check it manually", dir.Name())
	}
	return nil
}

// Sync brings one account to the wanted state and tells what it changed.
func Sync(k Kind, a gatectl.Account) (string, error) {
	if os.Geteuid() != 0 {
		return "", gatectl.Errorf("only root may manage accounts")
	}
	if err := ValidName(a.Name); err != nil {
		return "", err
	}
	u, lookupErr := user.Lookup(a.Name)
	exists := lookupErr == nil
	if lookupErr != nil && !errors.As(lookupErr, new(user.UnknownUserError)) {
		return "", lookupErr
	}
	own, err := isManaged(k, a.Name)
	if err != nil {
		return "", err
	}
	if exists && !own {
		return "", gatectl.Errorf("account %s already exists and is not managed by gateOS", a.Name)
	}
	if !a.Present {
		if !exists {
			return "unchanged", nil
		}
		if list, err := managed(k); err != nil {
			return "", err
		} else if len(list) <= 1 {
			return "", gatectl.Errorf("account %s is the last administrator account and is kept", a.Name)
		}
		_, _ = command.Run(limit, "/usr/bin/pkill", "-KILL", "-U", a.Name)
		_, err = command.Run(limit, "/usr/sbin/userdel", "-r", a.Name)
		return "removed", change.SyncAccounts(err)
	}
	if err = ValidHash(a.Hash); err != nil {
		return "", err
	}
	keys, err := checkKeys(a.Keys)
	if err != nil {
		return "", err
	}
	oldKeys, newHash := "", true
	if exists {
		// A file that cannot be read counts as empty: its keys are replaced.
		oldKeys, _, _ = change.ReadText(filepath.Join(u.HomeDir, ".ssh", "authorized_keys"))
		passwd, err := os.ReadFile(masterPasswd)
		if err != nil {
			return "", err
		}
		newHash = !strings.Contains("\n"+string(passwd), "\n"+a.Name+":"+a.Hash+":")
	}
	if !exists {
		groups := strings.Join(append([]string{k.Group}, k.Groups...), ",")
		_, err = command.Run(limit, "/usr/sbin/useradd", "-m", "-k", "/etc/skel", "-g", "=uid", "-G", groups, "-L", k.Class,
			"-c", k.Comment, "-s", k.Shell, a.Name)
		if err = change.SyncAccounts(err); err != nil {
			return "", err
		}
		if u, err = user.Lookup(a.Name); err != nil {
			return "", err
		}
	}
	// An account created just now has no password until here.
	if newHash {
		if err = SetHash(a.Name, a.Hash); err != nil {
			return "", err
		}
	}
	done := changes(!exists, newHash, oldKeys, strings.Join(keys, "\n"))
	return done, writeKeys(u, keys)
}

const masterPasswd = "/etc/master.passwd"

// SetHash replaces the password hash of an account. usermod(8) takes it as an
// argument, which every account can read in the list of processes. This does
// what vipw(8) does: /etc/ptmp is the lock of the accounts and becomes the new
// file with pwd_mkdb(8).
func SetHash(name, hash string) error {
	if err := ValidHash(hash); err != nil {
		return err
	}
	const next = "/etc/ptmp"
	f, err := os.OpenFile(next, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	for end := time.Now().Add(10 * time.Second); errors.Is(err, os.ErrExist) && time.Now().Before(end); {
		time.Sleep(200 * time.Millisecond)
		f, err = os.OpenFile(next, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	}
	if errors.Is(err, os.ErrExist) {
		return gatectl.Errorf("the accounts are being changed by another program, which holds %s", next)
	}
	if err != nil {
		return err
	}
	text, err := os.ReadFile(masterPasswd)
	changed := ""
	if err == nil {
		changed, err = withHash(string(text), name, hash)
	}
	if err == nil {
		_, err = f.WriteString(changed)
	}
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		_, err = command.Run(limit, "/usr/sbin/pwd_mkdb", "-p", "-u", name, next)
	}
	if err != nil {
		if e := os.Remove(next); !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
		return err
	}
	return change.SyncAccounts(nil)
}
