package client

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// An empty directory is the monotonic marker. Concurrent sessions cannot
// overwrite another host's floor or partially write the marker.
func managedFloorPath(known, base string) (string, error) {
	if known == "" {
		known = defaultKnownServersFile()
	}
	if known == "" {
		return "", errors.New("cannot locate managed security trust state")
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return "", errors.New("missing server identity")
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	id := sha256.Sum256([]byte(net.JoinHostPort(strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), port)))
	return filepath.Join(known+".pq", hex.EncodeToString(id[:])), nil
}
func hasManagedFloor(path string) (bool, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !st.IsDir() {
		return false, errors.New("invalid managed security trust record")
	}
	return true, nil
}

// A tightened property can be added once. A hard link publishes a fully
// written value without replacing one concurrently installed by another client.
func enforceFloorProperty(dir, name, value string, persist bool) error {
	existing, err := readFloorProperty(dir, name)
	if err == nil {
		if existing != value {
			return fmt.Errorf("remembered %s requirement changed; review the origin security policy", name)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !persist || value == "" {
		return nil
	}
	path := filepath.Join(dir, name)
	f, err := os.CreateTemp(dir, ".policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(value); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Link(f.Name(), path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		return enforceFloorProperty(dir, name, value, false)
	}
	return nil
}

func readFloorProperty(dir, name string) (string, error) {
	path := filepath.Join(dir, name)
	st, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Size() > 256 {
		return "", errors.New("invalid remembered security property")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil {
		return "", err
	}
	if len(b) == 0 || len(b) > 256 {
		return "", errors.New("invalid remembered security property")
	}
	return string(b), nil
}

// A deployed trust file may be a read-only Secret or ConfigMap. Keep the
// existing adjacent marker and the writable per-user state in the trust check.
type managedFloors []string

func managedFloorLocations(known, base string) (managedFloors, error) {
	primary, err := managedFloorPath(known, base)
	if err != nil {
		return nil, err
	}
	result := managedFloors{primary}
	if state := defaultKnownServersFile(); state != "" {
		fallback, err := managedFloorPath(state, base)
		if err != nil {
			return nil, err
		}
		if fallback != primary {
			result = append(result, fallback)
		}
	}
	return result, nil
}

func (f managedFloors) established() (bool, error) {
	seen := false
	for _, dir := range f {
		exists, err := hasManagedFloor(dir)
		if err != nil {
			return false, err
		}
		seen = seen || exists
	}
	return seen, nil
}

func (f managedFloors) originPin(configured string) (string, error) {
	for _, dir := range f {
		pin, err := readFloorProperty(dir, "origin-pin")
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if configured != "" && configured != pin {
			return "", errors.New("remembered origin-pin requirement changed; review the origin security policy")
		}
		configured = pin
	}
	return configured, nil
}

func (f managedFloors) check(name, value string) error {
	if name == "" {
		return nil
	}
	for _, dir := range f {
		if err := enforceFloorProperty(dir, name, value, false); err != nil {
			return err
		}
	}
	return nil
}

func (f managedFloors) remember(pin, companion, verified string) error {
	if err := f.check("origin-pin", pin); err != nil {
		return err
	}
	if err := f.check(companion, verified); err != nil {
		return err
	}
	var last error
	for _, dir := range f {
		err := os.MkdirAll(dir, 0700)
		if err == nil {
			err = enforceFloorProperty(dir, "origin-pin", pin, true)
		}
		if err == nil && companion != "" {
			err = enforceFloorProperty(dir, companion, verified, true)
		}
		if err == nil {
			return nil
		}
		if !errors.Is(err, os.ErrPermission) && !errors.Is(err, syscall.EROFS) {
			return err
		}
		last = err
	}
	if last != nil {
		return last
	}
	return errors.New("no writable managed security state directory")
}

// ArchiveManagedFloor is an explicit administrative reset. Keeping the old
// directories provides a local record and permits restoring the previous floor.
func ArchiveManagedFloor(known, base string) (string, error) {
	base, err := NormalizeServerURL(base)
	if err != nil {
		return "", err
	}
	locations, err := managedFloorLocations(known, base)
	if err != nil {
		return "", err
	}
	var archived []string
	for _, dir := range locations {
		found, err := hasManagedFloor(dir)
		if err != nil {
			return "", err
		}
		if !found {
			continue
		}
		dest := dir + ".reset-" + time.Now().UTC().Format("20060102T150405.000000000Z")
		if err := os.Rename(dir, dest); err != nil {
			return "", err
		}
		archived = append(archived, dest)
	}
	if len(archived) == 0 {
		return "", errors.New("no recorded managed security requirement for this origin")
	}
	return strings.Join(archived, "\n"), nil
}

func companionFloorName(fingerprint string) string {
	id := sha256.Sum256([]byte(fingerprint))
	return "ssh-companion-" + hex.EncodeToString(id[:])
}
