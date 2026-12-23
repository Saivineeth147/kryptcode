// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package keystore reads keys from the macOS keychain and from 1Password,
// through the command line tool that each of them ships. A key travels only
// over a pipe from that tool: never in process arguments, in an environment
// variable or in a file, and never in an error.
package keystore

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// How long one read may take, prompts included. The keychain gets more time:
// a prompt stays on the screen after security is stopped, and asking again on
// top of it leaves macOS unable to show any more prompts (seen on 15 and 26).
const (
	DefaultTimeout  = 60 * time.Second
	KeychainTimeout = 5 * time.Minute
)

// maxOutput is the most that is read from a tool. No API key comes close.
const maxOutput = 64 << 10

// securityTool is part of macOS, on the sealed system volume.
const securityTool = "/usr/bin/security"

// Reader reads keys. A Reader that got no answer from a store, or was
// refused by the person at the keyboard, does not ask that store again.
type Reader struct {
	// OpPath is the 1Password tool to use; empty means the usual places.
	// PATH is never searched, so a program called op that sits earlier on
	// it is not run.
	OpPath string
	// Environ is the environment for the tools. Nil means this process's.
	Environ []string
	// Timeout is per read; 0 means KeychainTimeout or DefaultTimeout.
	Timeout time.Duration

	goos     string           // tests; "" means this system
	security string           // tests; "" means securityTool
	stopped  map[string]error // store -> why it is not asked again
	seen     map[string][]byte
}

// blockedError is a failure that the next read from the same store would
// run into as well.
type blockedError struct{ msg string }

func (e *blockedError) Error() string { return e.msg }

func (r *Reader) read(store, id string, get func() ([]byte, error)) ([]byte, error) {
	if v, ok := r.seen[id]; ok {
		return v, nil // the same key for two secrets: one prompt
	}
	if r.stopped[store] != nil {
		return nil, fmt.Errorf("not read either, because %s failed for a secret before it", store)
	}
	v, err := get()
	if err == nil {
		v, err = clean(v)
	}
	if err != nil {
		var be *blockedError
		if errors.As(err, &be) {
			if r.stopped == nil {
				r.stopped = map[string]error{}
			}
			r.stopped[store] = err
		}
		return nil, err
	}
	if r.seen == nil {
		r.seen = map[string][]byte{}
	}
	r.seen[id] = v
	return v, nil
}

// clean drops line breaks at the end, as for keys read from files, and
// refuses values that cannot be sent in a header.
func clean(v []byte) ([]byte, error) {
	v = bytes.TrimRight(v, "\r\n")
	if len(v) == 0 {
		return nil, errors.New("the value there is empty")
	}
	if bytes.ContainsAny(v, "\r\n") {
		return nil, errors.New("the value there has more than one line; KryptCode needs a single key")
	}
	for _, c := range v {
		if c < 0x20 || c == 0x7f {
			return nil, errors.New("the value there has a control character in it")
		}
	}
	return v, nil
}

// CheckName checks a keychain service or account name.
func CheckName(s string) error {
	if s == "" {
		return errors.New("is empty")
	}
	for _, c := range []byte(s) {
		if c < 0x20 || c == 0x7f {
			return errors.New("has a control character in it")
		}
	}
	return nil
}

// KeychainReady says whether this system has a keychain. It starts nothing.
func (r *Reader) KeychainReady() error {
	if r.system() != "darwin" {
		return &blockedError{"the keychain exists only on macOS; use from_1password, from_env or from_file on this system"}
	}
	return nil
}

// Keychain reads a generic password from the user's keychains.
func (r *Reader) Keychain(service, account string) ([]byte, error) {
	return r.read("the keychain", "keychain\x00"+service+"\x00"+account, func() ([]byte, error) {
		if err := r.KeychainReady(); err != nil {
			return nil, err
		}
		tool := r.security
		if tool == "" {
			tool = securityTool
		}
		// -g and not -w: -w prints a value with non-ASCII bytes or line
		// breaks as bare hex, which looks just like a key made of hex
		// digits. -g marks hex with 0x. It prints the value on stderr, so
		// stderr is never shown.
		res, err := r.run(KeychainTimeout, tool, "find-generic-password", "-s", service, "-a", account, "-g")
		if err != nil {
			if errors.Is(err, errNoAnswer) {
				return nil, &blockedError{err.Error() + ". If macOS still shows a prompt, press Deny there before you start KryptCode again: asking again while it is open can leave macOS unable to show any more prompts"}
			}
			return nil, err
		}
		if res.code != 0 {
			return nil, keychainError(res.code)
		}
		return parseSecurity(res.stderr)
	})
}

// keychainError explains an exit code of security, which is the low byte of
// a macOS status code.
func keychainError(code int) error {
	switch code {
	case 44: // errSecItemNotFound
		return errors.New("the keychain has no such item; add it as docs/CONFIG.md shows, with exactly this service and account")
	case 36: // errSecInteractionNotAllowed
		return &blockedError{"macOS cannot ask you here (for example over SSH), and it has to: the keychain is locked, or this item needs your approval. Unlock the keychain with security unlock-keychain, or start KryptCode from a terminal on the Mac's own screen"}
	case 51: // errSecAuthFailed
		return &blockedError{"the keychain did not accept the password"}
	case 128: // userCanceledErr
		return &blockedError{"the keychain prompt was refused"}
	}
	return fmt.Errorf("the keychain could not be read (security exit code %d)", code)
}

// parseSecurity reads the value from what security -g writes to stderr:
//
//	password: "text"           printable ASCII without a backslash, as is
//	password: 0x6B65790A  "…"  anything else, in hex, then a readable form
//	password:                  an empty value
func parseSecurity(out []byte) ([]byte, error) {
	errFormat := errors.New("security gave an answer KryptCode cannot read; please report this, without the answer")
	var line []byte
	found := false
	for _, l := range bytes.Split(out, []byte("\n")) {
		if rest, ok := bytes.CutPrefix(l, []byte("password: ")); ok {
			if found {
				return nil, errFormat
			}
			line, found = rest, true
		}
	}
	switch {
	case !found:
		return nil, errFormat
	case len(line) == 0:
		return nil, nil
	case bytes.HasPrefix(line, []byte("0x")):
		digits, _, _ := bytes.Cut(line[2:], []byte(" "))
		v := make([]byte, hex.DecodedLen(len(digits)))
		if _, err := hex.Decode(v, digits); err != nil {
			return nil, errFormat
		}
		return v, nil
	case len(line) >= 2 && line[0] == '"' && line[len(line)-1] == '"':
		return line[1 : len(line)-1], nil
	}
	return nil, errFormat
}

// refSegment holds the characters 1Password allows in secret references.
// Anything else has to be named by its ID.
var refSegment = regexp.MustCompile(`^[A-Za-z0-9_.-]([A-Za-z0-9 _.-]*[A-Za-z0-9_.-])?$`)

// CheckRef checks a 1Password secret reference.
func CheckRef(ref string) error {
	rest, ok := strings.CutPrefix(ref, "op://")
	if !ok {
		return errors.New("must look like op://VAULT/ITEM/FIELD")
	}
	if strings.ContainsAny(rest, "?#") {
		return errors.New("must name a plain field: one-time passwords and other ?attributes are not supported")
	}
	segs := strings.Split(rest, "/")
	if len(segs) < 3 || len(segs) > 4 {
		return errors.New("must look like op://VAULT/ITEM/FIELD or op://VAULT/ITEM/SECTION/FIELD")
	}
	for _, s := range segs {
		if !refSegment.MatchString(s) {
			return errors.New("may hold only letters, digits, spaces, - _ and . in each part; use the ID of a vault, item or field whose name has something else")
		}
	}
	return nil
}

// OnePasswordReady says whether op is there and may be run. It does not
// start op, so nobody is asked to approve anything.
func (r *Reader) OnePasswordReady() error {
	_, err := r.opTool()
	return err
}

// OnePassword reads the field that a secret reference names.
func (r *Reader) OnePassword(ref string) ([]byte, error) {
	if err := CheckRef(ref); err != nil {
		return nil, err
	}
	return r.read("1Password", "1password\x00"+ref, func() ([]byte, error) {
		tool, err := r.opTool()
		if err != nil {
			return nil, &blockedError{err.Error()}
		}
		res, err := r.run(DefaultTimeout, tool, "read", "--no-newline", ref)
		if errors.Is(err, errNoAnswer) {
			return nil, &blockedError{err.Error() + "; is it waiting for you to unlock or approve?"}
		}
		if err != nil {
			return nil, err
		}
		if res.code != 0 {
			return nil, r.opError(res)
		}
		if res.over {
			return nil, errors.New("the value there is too long to be a key")
		}
		return res.stdout, nil
	})
}

var (
	opPrefix = regexp.MustCompile(`^\[ERROR\]( \d{4}/\d\d/\d\d \d\d:\d\d:\d\d)? *`)
	opQuoted = regexp.MustCompile(`"[^"]*"`)
	opAccess = regexp.MustCompile(`(?i)sign(ed)?[ -]?in|session|authori[sz]|authenticat|no accounts?|connect(ing)? to|dismiss|locked|token`)
)

// opError passes on the first line of what op says, which names the item or
// the problem and never a value.
func (r *Reader) opError(res *result) error {
	line, _, _ := strings.Cut(strings.TrimSpace(string(res.stderr)), "\n")
	line = opPrefix.ReplaceAllString(line, "")
	for _, kv := range r.environ() {
		// Should op ever quote the credential it was given.
		if k, v, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "OP_") && len(v) >= 8 {
			line = strings.ReplaceAll(line, v, "[hidden]")
		}
	}
	line = strings.Map(func(c rune) rune {
		if c < 0x20 || c >= 0x7f && c < 0xa0 || c == 0x2028 || c == 0x2029 {
			return ' '
		}
		return c
	}, line)
	if rs := []rune(line); len(rs) > 300 {
		line = string(rs[:300]) + "..."
	}
	line = strings.TrimRight(line, ". ")
	if line == "" {
		return fmt.Errorf("1Password's op failed with exit code %d and no message", res.code)
	}
	if opAccess.MatchString(opQuoted.ReplaceAllString(line, "")) { // an item may be called "token"
		return &blockedError{"1Password's op says: " + line + ". Unlock the 1Password app and turn on its command line integration, or run op signin, or set OP_SERVICE_ACCOUNT_TOKEN for kryptcode run"}
	}
	return errors.New("1Password's op says: " + line)
}

// opPlaces are where 1Password's installers and package managers put op.
func (r *Reader) opPlaces() []string {
	switch r.system() {
	case "darwin":
		return []string{"/opt/homebrew/bin/op", "/usr/local/bin/op"}
	case "windows":
		return []string{
			filepath.Join(os.Getenv("ProgramFiles"), "1Password CLI", "op.exe"),
			filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "WinGet", "Links", "op.exe"),
		}
	}
	return []string{"/usr/bin/op", "/usr/local/bin/op"}
}

func (r *Reader) opTool() (string, error) {
	if r.OpPath != "" {
		return r.OpPath, checkTool(r.OpPath)
	}
	places := r.opPlaces()
	for _, p := range places {
		if _, err := os.Stat(p); err == nil {
			return p, checkTool(p)
		}
	}
	msg := "1Password's command line tool, op, is not in " + strings.Join(places, " or ") + "; install it, or set op_path in the config to where it is"
	if p, err := exec.LookPath("op"); err == nil && filepath.IsAbs(p) {
		msg += " (there is one at " + p + ", which KryptCode does not run unless op_path names it)"
	}
	return "", errors.New(msg)
}

// checkTool refuses a program that any user of this machine could replace.
func checkTool(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("op_path %s is not an absolute path", path)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("1Password's command line tool cannot be used: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a program", path)
	}
	if runtime.GOOS == "windows" {
		return nil // access is not in the mode bits there
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("1Password's command line tool cannot be used: %w", err)
	}
	for _, p := range []string{path, target} {
		dir := filepath.Dir(p)
		for _, q := range []string{target, dir} {
			fi, err := os.Stat(q)
			if err != nil {
				return fmt.Errorf("1Password's command line tool cannot be used: %w", err)
			}
			if fi.Mode().Perm()&0o002 != 0 {
				return fmt.Errorf("every user of this machine can change %s, so KryptCode does not run %s", q, path)
			}
		}
		for up := filepath.Dir(dir); up != filepath.Dir(up); up = filepath.Dir(up) {
			if fi, err := os.Stat(up); err == nil && fi.Mode().Perm()&0o002 != 0 && fi.Mode()&os.ModeSticky == 0 {
				return fmt.Errorf("every user of this machine can change %s, so KryptCode does not run %s", up, path)
			}
		}
	}
	return nil
}

func (r *Reader) system() string {
	if r.goos != "" {
		return r.goos
	}
	return runtime.GOOS
}

func (r *Reader) environ() []string {
	if r.Environ != nil {
		return r.Environ
	}
	return os.Environ()
}

type result struct {
	code           int
	stdout, stderr []byte
	over           bool // more output than maxOutput
}

// capped keeps the first maxOutput bytes and drops the rest, so that the
// tool can finish.
type capped struct {
	b    bytes.Buffer
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := maxOutput - c.b.Len(); n > room {
		p, c.over = p[:room], true
	}
	c.b.Write(p)
	return n, nil
}

// errNoAnswer is a tool that ran into the timeout.
var errNoAnswer = errors.New("did not answer")

// run starts a tool without a shell and without input, and waits for it.
// Errors name the tool and nothing it wrote.
func (r *Reader) run(timeout time.Duration, tool string, args ...string) (*result, error) {
	if r.Timeout != 0 {
		timeout = r.Timeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var out, errOut capped
	cmd := exec.CommandContext(ctx, tool, args...) //nolint:gosec // a fixed or checked path, and no shell
	cmd.Env = r.environ()
	cmd.Stdout, cmd.Stderr = &out, &errOut
	// op can leave a helper running that keeps the pipes open.
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%s %w within %s", filepath.Base(tool), errNoAnswer, timeout)
	}
	var ee *exec.ExitError
	switch {
	case err == nil, errors.Is(err, exec.ErrWaitDelay): // it ended well; a helper held the pipe
	case errors.As(err, &ee):
		if ee.ExitCode() < 0 {
			return nil, fmt.Errorf("%s was stopped before it answered", filepath.Base(tool))
		}
	default:
		return nil, &blockedError{fmt.Sprintf("%s could not be started: %v", tool, err)}
	}
	return &result{code: cmd.ProcessState.ExitCode(), stdout: out.b.Bytes(), stderr: errOut.b.Bytes(), over: out.over || errOut.over}, nil
}
