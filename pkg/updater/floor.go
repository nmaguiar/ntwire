package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Stored alongside the installation, so replacing a binary or restoring its
// previous copy does not reset this updater's verification requirement.
type updateFloor struct {
	Key     string `json:"ml_dsa_65"`
	Version string `json:"minimum_version"`
}

func runningUpdateTarget() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	p, err = filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(p, filepath.FromSlash("/Contents/MacOS/ntwire-gui")), nil
}

func (c Client) withUpdateFloor(target string) (Client, updateFloor, error) {
	var floor updateFloor
	path := target + ".update-policy"
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, floor, nil
	}
	if err != nil {
		return c, floor, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxPQSignature {
		return c, floor, errors.New("invalid update policy file")
	}
	f, err := os.Open(path)
	if err != nil {
		return c, floor, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPQSignature+1))
	if err != nil {
		return c, floor, err
	}
	if len(b) > maxPQSignature || json.Unmarshal(b, &floor) != nil || floor.Key == "" {
		return c, floor, errors.New("invalid persisted update policy")
	}
	if _, err := version(floor.Version); err != nil {
		return c, floor, err
	}
	if c.PQKey != "" && c.PQKey != floor.Key {
		return c, floor, errors.New("embedded and installed update trust anchors differ")
	}
	c.PQKey = floor.Key
	return c, floor, nil
}

func (f updateFloor) allow(candidate string) error {
	if f.Version == "" {
		return nil
	}
	older, err := Newer(f.Version, candidate)
	if err != nil {
		return err
	}
	if older {
		return fmt.Errorf("release is older than installation floor %s", f.Version)
	}
	return nil
}

// Publish the floor before activation. A failed replacement can retry the same
// signed version. The installation lock serializes this with other helpers.
func storeUpdateFloor(target, staging string, f updateFloor) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	path := filepath.Join(staging, "update-policy")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	if _, err = file.Write(b); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(path, target+".update-policy")
}

func (c Client) verifyRunningPolicy(r *Release) (Manifest, error) {
	target, err := runningUpdateTarget()
	if err != nil {
		return Manifest{}, err
	}
	verifier, floor, err := c.withUpdateFloor(target)
	if err != nil {
		return Manifest{}, err
	}
	m, err := verifier.VerifyRelease(r)
	if err == nil {
		err = floor.allow(m.Version)
	}
	return m, err
}
