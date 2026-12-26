// Package quickconfig shares the init command's prompts and private file handling.
package quickconfig

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/nmaguiar/ntwire/internal/privatepath"
	"github.com/nmaguiar/ntwire/pkg/sshkey"
	"github.com/nmaguiar/ntwire/pkg/ui"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

type Wizard struct {
	*ui.UI
	Flags    *flag.FlagSet
	Path     string
	Batch    bool
	Existing bool
	scanner  *bufio.Scanner
	err      error
	created  []string
}

func New(tool, path string, in io.Reader, u *ui.UI) *Wizard {
	f := flag.NewFlagSet(tool+" init", flag.ContinueOnError)
	f.SetOutput(io.Discard) // flag errors may echo sensitive arguments
	w := &Wizard{UI: u, Flags: f, scanner: bufio.NewScanner(in)}
	f.StringVar(&w.Path, "config", path, "new YAML file in an existing directory")
	f.BoolVar(&w.Batch, "non-interactive", false, "use only flags and defaults")
	f.Usage = func() {
		ui.Spec{Tool: f.Name(), Tagline: "Create a minimal configuration without overwriting files", Flags: ui.FlagsOf(f)}.Fprint(u.Err, u)
	}
	return w
}

// Dispatch handles both help init and init -h before the daemon parses flags.
func Dispatch(args []string, run func([]string, io.Reader, *ui.UI) error) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "help" && len(args) > 1 && args[1] == "init" {
		args = []string{"init", "-h"}
	}
	if args[0] != "init" {
		return false
	}
	u := ui.New(os.Stdout, os.Stderr, false)
	if err := run(args[1:], os.Stdin, u); err != nil && !errors.Is(err, flag.ErrHelp) {
		u.Errorf("init: %v", err)
		os.Exit(2)
	}
	return true
}

func (w *Wizard) Parse(args []string) error {
	if err := w.Flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errors.New("invalid flags, see init -h")
	}
	if w.Flags.NArg() != 0 || w.Path == "" || strings.IndexFunc(w.Path, unicode.IsControl) >= 0 {
		return errors.New("expected flags and a new -config path")
	}
	if info, err := os.Lstat(w.Path); !os.IsNotExist(err) {
		// Only a plain interactive rerun may inspect the existing output.
		onlyPath := true
		w.Flags.Visit(func(f *flag.Flag) {
			if f.Name != "config" {
				onlyPath = false
			}
		})
		if err == nil && info.Mode().IsRegular() && !w.Batch && onlyPath {
			w.Existing = true
			return nil
		}
		return errors.New("configuration already exists or is inaccessible")
	}
	if !w.Batch {
		w.Info("Press Enter for defaults or type /cancel to stop. Never paste private keys or secrets.")
	}
	return nil
}

// ShowExisting runs the owning binary's loader without starting listeners or
// displaying configuration contents.
func ShowExisting[T any](w *Wizard, load func(string) (T, error)) error {
	if _, err := load(w.Path); err != nil {
		return errors.New("existing configuration is invalid or unreadable, use -check-config for details")
	}
	w.Info("Existing configuration %s is valid and unchanged.", w.Path)
	w.commands()
	return nil
}

func (w *Wizard) Repeat(name, usage string) *[]string {
	var values []string
	w.Flags.Func(name, usage+" (repeatable)", func(v string) error { values = append(values, v); return nil })
	return &values
}

func (w *Wizard) Ask(value, label, def string, valid func(string) bool) string {
	for w.err == nil {
		v := value
		if v == "" && !w.Batch {
			fmt.Fprint(w.Out, label)
			if def != "" {
				fmt.Fprintf(w.Out, " [%s]", def)
			}
			fmt.Fprint(w.Out, ": ")
			if !w.scanner.Scan() {
				w.err = errors.New("setup cancelled or input unavailable")
				break
			}
			v = strings.TrimSpace(w.scanner.Text())
			if v == "/cancel" {
				w.err = errors.New("setup cancelled")
				break
			}
		}
		if v == "" {
			v = def
		}
		if v != "" && strings.IndexFunc(v, unicode.IsControl) < 0 && (valid == nil || valid(v)) {
			return v
		}
		if w.Batch || value != "" {
			w.err = fmt.Errorf("missing or invalid input for %s", label)
			break
		}
		w.Warn("Invalid entry. Try again.")
	}
	return ""
}

func (w *Wizard) Err() error { return w.err }

// Entries uses the complete list from flags or asks for at least one entry.
func (w *Wizard) Entries(what string, values []string) iter.Seq2[int, string] {
	return func(yield func(int, string) bool) {
		if len(values) > 0 {
			for i, v := range values {
				if v == "" {
					w.err = fmt.Errorf("empty %s", what)
					return
				}
				if !yield(i, v) {
					return
				}
			}
			return
		}
		for i := 0; ; i++ {
			if !yield(i, "") || !w.more(what) {
				return
			}
		}
	}
}

func (w *Wizard) more(what string) bool {
	if w.Batch {
		return false
	}
	return strings.HasPrefix(w.Ask("", "Add another "+what+"? (y/n)", "n", OneOf("y", "yes", "n", "no")), "y")
}

func OneOf(options ...string) func(string) bool {
	return func(v string) bool { return slices.Contains(options, v) }
}

var labelPattern = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func Label(s string) bool { return labelPattern.MatchString(s) }

func Domain(s string) bool {
	if len(s) > 253 || net.ParseIP(s) != nil {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !Label(part) {
			return false
		}
	}
	return true
}

func Port(s string) bool {
	n, e := strconv.ParseUint(s, 10, 16)
	return e == nil && n > 0 && strconv.Itoa(int(n)) == s
}

func Endpoint(s string) bool {
	h, p, e := net.SplitHostPort(s)
	if ip := net.ParseIP(h); ip != nil {
		return e == nil && Port(p) && !ip.IsUnspecified() && !ip.IsMulticast()
	}
	return e == nil && Port(p) && Domain(strings.ToLower(h))
}

// Nearby limits discovery to ordinary files beside the requested configuration.
// Explicit paths still use the caller's working directory.
func (w *Wizard) Nearby(name string) string {
	path := filepath.Join(filepath.Dir(w.Path), name)
	if st, err := os.Lstat(path); err == nil && st.Mode().IsRegular() {
		return path
	}
	return ""
}

func (w *Wizard) AskPublicKey(value, label, def, hint string) (string, error) {
	if !w.Batch && value == "" && def != "" && w.err == nil {
		if path := w.Nearby(def); path != "" {
			if pub, err := publicKey(path); err == nil {
				key, _, _ := sshkey.ParsePublicString(pub)
				w.Info("Using %s (%s)", path, sshkey.Fingerprint(key))
				return pub, nil
			}
			w.Warn("Cannot use %s. Choose a valid public key file.", def)
		} else if hint != "" {
			w.Info("%s", hint)
		}
	}

	for {
		path := w.Ask(value, label, def, nil)
		if w.err != nil {
			return "", w.err
		}
		key, err := publicKey(path)
		if err == nil || w.Batch || value != "" {
			return key, err
		}
		w.Warn("%v", err)
	}
}

// publicKey copies only canonical public material, dropping comments and rejecting options.
func publicKey(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("cannot read public key file")
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(b)
	if err != nil || len(options) != 0 || len(strings.TrimSpace(string(rest))) != 0 || strings.Contains(string(b), "PRIVATE KEY") {
		return "", errors.New("expected one OpenSSH public key without options")
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), nil
}

func (w *Wizard) Write(path, content string) error {
	if err := privatepath.WriteNewSecret(path, []byte(content)); err != nil {
		return err
	}
	w.created = append(w.created, path)
	return nil
}

func (w *Wizard) Mkdir(path string) error {
	if err := os.Mkdir(path, 0700); err != nil {
		return err
	}
	w.created = append(w.created, path)
	return privatepath.Restrict(path, true)
}

func (w *Wizard) Rollback() {
	for i := len(w.created) - 1; i >= 0; i-- {
		_ = os.Remove(w.created[i])
	}
}

// sparse follows the config structs' YAML tags but omits zero fields even
// where the full configuration schema has no omitempty. Only use this with
// freshly populated structs, before applying loader defaults.
func sparse(v reflect.Value) any {
	switch v.Kind() {
	case reflect.Pointer:
		return sparse(v.Elem())
	case reflect.Struct:
		fields := make(map[string]any)
		for i := 0; i < v.NumField(); i++ {
			field := v.Type().Field(i)
			name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
			if field.IsExported() && name != "" && name != "-" && !v.Field(i).IsZero() {
				fields[name] = sparse(v.Field(i))
			}
		}
		return fields
	case reflect.Slice:
		items := make([]any, v.Len())
		for i := range items {
			items[i] = sparse(v.Index(i))
		}
		return items
	default:
		return v.Interface()
	}
}

func (w *Wizard) Save(config any, validate func(string) error) error {
	if w.err != nil {
		return w.err
	}
	data, err := yaml.Marshal(sparse(reflect.ValueOf(config)))
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(w.Path), ".ntwire-init-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = validate(tmp.Name()); err != nil {
		return err
	}
	if err = w.Write(w.Path, string(data)); err != nil {
		return err
	}
	w.created = nil
	w.Success("Created %s", w.Path)
	w.commands()
	return nil
}

func (w *Wizard) commands() {
	tool := strings.TrimSuffix(w.Flags.Name(), " init")
	fmt.Fprintf(w.Out, "%s -check-config -config %s\n%s -config %s\n", tool, quote(w.Path), tool, quote(w.Path))
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

// GenerateIdentity creates the pair inside a new private directory so neither
// file can collide with an existing key or public-key sidecar.
func (w *Wizard) GenerateIdentity(path string) error {
	if err := w.Mkdir(filepath.Dir(path)); err != nil {
		return err
	}
	if _, err := sshkey.GenerateIdentityFile(path); err != nil {
		return err
	}
	w.created = append(w.created, path, path+".pub")
	return nil
}
