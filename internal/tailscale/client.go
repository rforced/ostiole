package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"ostiole/internal/procgroup"
)

// Binary is the command this package drives.
const Binary = "tailscale"

// UpTimeout is how long `tailscale up` waits for a login before it gives up.
const UpTimeout = 3 * time.Minute

// Runner runs the tailscale command line. The real one execs it; tests
// hand over canned output.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	// Stream starts the command and returns its stdout. The caller reads
	// to the end and then waits.
	Stream(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error)
}

// Client talks to tailscaled through the CLI.
type Client struct {
	// Bin is the command; empty is Binary on PATH.
	Bin string
	// Run executes it; nil execs.
	Run Runner
}

// New returns a client that runs the installed tailscale command.
func New() *Client { return &Client{Bin: Binary, Run: execRunner{}} }

func (c *Client) bin() string {
	if c.Bin == "" {
		return Binary
	}
	return c.Bin
}

func (c *Client) runner() Runner {
	if c.Run == nil {
		return execRunner{}
	}
	return c.Run
}

// Status asks the daemon what it is doing. A daemon that is not running
// makes this an error, which is what the page turns into "not running".
func (c *Client) Status(ctx context.Context) (*Status, error) {
	out, err := c.runner().Run(ctx, c.bin(), "status", "--json")
	if err != nil {
		return nil, fmt.Errorf("tailscale status: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return ParseStatus(out)
}

// SelfStatus asks the daemon about this node without listing its peers.
func (c *Client) SelfStatus(ctx context.Context) (*Status, error) {
	out, err := c.runner().Run(ctx, c.bin(), "status", "--json", "--peers=false")
	if err != nil {
		return nil, fmt.Errorf("tailscale status: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return ParseStatus(out)
}

// Set pushes the preferences. It works before a login, so an apply does not
// have to wait for one.
func (c *Client) Set(ctx context.Context, args []string) error {
	out, err := c.runner().Run(ctx, c.bin(), append([]string{"set"}, args...)...)
	if err != nil {
		return fmt.Errorf("tailscale set: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Logout drops the node's key. The node stays in the tailnet's admin
// console, so a later login puts this router back as it was.
func (c *Client) Logout(ctx context.Context) error {
	out, err := c.runner().Run(ctx, c.bin(), "logout")
	if err != nil {
		return fmt.Errorf("tailscale logout: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// upEvent is one object of `tailscale up --json`: the command prints an
// indented object per event rather than one document at the end.
type upEvent struct {
	AuthURL      string `json:"AuthURL"`
	BackendState string `json:"BackendState"`
	Error        string `json:"Error"`
}

// upObjectLimit bounds the bytes the reader looks at between two decoded
// objects, skipped text and failed attempts included; the QR code an event
// can carry is a few kilobytes. Past it, Login stops reading objects and
// drains stdout.
const upObjectLimit = 1 << 20

var errObjectTooLarge = errors.New("tailscale up object exceeds limit")

type limitedReader struct {
	r     io.Reader
	n     int64
	limit int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n >= l.limit {
		return 0, errObjectTooLarge
	}
	if rem := l.limit - l.n; int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := l.r.Read(p)
	l.n += int64(n)
	return n, err
}

func (l *limitedReader) reset() { l.n = 0 }

func skipToBrace(r io.Reader) error {
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n > 0 && b[0] == '{' {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Login runs `tailscale up` and returns as soon as it knows whether a
// browser is needed. authURL is the link to open, empty when the node came
// up without one; done carries the command's own verdict once it has exited.
// An early error hands done back as well, so a caller can wait for the exit
// before it touches the node; it is nil only when the command did not start.
//
// The auth key is never an argument: any local user can read a process's
// arguments. It goes to up in a new file in keyDir, which only root can read,
// and the file is removed once up has exited. Every error Login hands back has
// the key struck out.
func (c *Client) Login(ctx context.Context, args []string, loginServer, authKey, keyDir string) (string, <-chan error, error) {
	return c.up(ctx, args, loginServer, authKey, keyDir)
}

// Relogin runs `tailscale up --force-reauth` to register this router again
// after it was removed from the tailnet.
func (c *Client) Relogin(ctx context.Context, args []string, loginServer, authKey, keyDir string) (string, <-chan error, error) {
	return c.up(ctx, args, loginServer, authKey, keyDir, "--force-reauth", "--accept-risk=lose-ssh")
}

func (c *Client) up(ctx context.Context, args []string, loginServer, authKey, keyDir string, extra ...string) (string, <-chan error, error) {
	argv := append([]string{"up", "--reset", "--json", "--timeout=" + UpTimeout.String()}, args...)
	argv = append(argv, extra...)
	if loginServer != "" {
		argv = append(argv, "--login-server="+loginServer)
	}
	forget := func() {}
	if authKey != "" {
		path, err := writeKey(keyDir, authKey)
		if err != nil {
			return "", nil, redact(fmt.Errorf("tailscale up: %w", err), authKey)
		}
		forget = func() { _ = os.Remove(path) }
		argv = append(argv, "--auth-key=file:"+path)
	}
	stdout, wait, err := c.runner().Stream(ctx, c.bin(), argv...)
	if err != nil {
		forget()
		return "", nil, redact(fmt.Errorf("tailscale up: %w", err), authKey)
	}

	done := make(chan error, 1)
	first := make(chan result, 1)
	go func() {
		defer stdout.Close()
		var once sync.Once
		answer := func(r result) { once.Do(func() { first <- r }) }
		rest := io.Reader(stdout)
		limit := &limitedReader{limit: upObjectLimit}
		for {
			limit.r = rest
			if err := skipToBrace(limit); err != nil {
				break
			}
			rest = io.MultiReader(strings.NewReader("{"), rest)
			limit.r = rest
			dec := json.NewDecoder(limit)
			var ev upEvent
			err := dec.Decode(&ev)
			if err != nil {
				var syntaxErr *json.SyntaxError
				if errors.As(err, &syntaxErr) || errors.Is(err, io.ErrUnexpectedEOF) {
					// On a syntax error (or EOF mid-value), dec.Buffered starts
					// at the opening '{'; step past it so a later object is read.
					buf := dec.Buffered()
					var skip [1]byte
					_, _ = buf.Read(skip[:])
					rest = io.MultiReader(buf, rest)
					continue
				}
				var typeErr *json.UnmarshalTypeError
				if errors.As(err, &typeErr) {
					limit.reset()
					rest = io.MultiReader(dec.Buffered(), rest)
					continue
				}
				break
			}
			limit.reset()
			rest = io.MultiReader(dec.Buffered(), rest)
			switch {
			case ev.Error != "":
				answer(result{err: redact(errors.New(ev.Error), authKey)})
			case ev.AuthURL != "":
				answer(result{url: ev.AuthURL})
			case ev.BackendState == StateRunning || ev.BackendState == StateNeedsMachineAuth:
				answer(result{})
			}
		}
		// Past the limit the loop stops early; the rest is read so that the
		// command does not block on a full pipe.
		_, _ = io.Copy(io.Discard, stdout)
		err := redact(wait(), authKey)
		forget()
		// Nothing usable was printed, so the exit status is the answer.
		answer(result{err: err})
		done <- err
	}()

	r := <-first
	if r.err != nil {
		return "", done, r.err
	}
	return r.url, done, nil
}

type result struct {
	url string
	err error
}

// tsKey is any key Tailscale issues: auth, OAuth client or API.
var tsKey = regexp.MustCompile(`tskey-[A-Za-z0-9_-]*`)

// authKeyChars are the characters of every key Tailscale or Headscale issues.
// up reads a value with a prefix such as "file:" as where to find the key, so
// a value outside them is never handed on.
var authKeyChars = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ErrAuthKey is what Login answers for a key with other characters in it.
var ErrAuthKey = errors.New("an auth key holds only letters, digits, - and _")

// ValidAuthKey reports whether key is made of the characters an auth key has.
func ValidAuthKey(key string) bool { return authKeyChars.MatchString(key) }

// KeyFiles is the pattern of the names of the files Login puts a key in.
const KeyFiles = "login-key-*"

// writeKey puts the key in a new file in dir, made with O_EXCL and mode 0600,
// and returns its path.
func writeKey(dir, key string) (string, error) {
	if !ValidAuthKey(key) {
		return "", ErrAuthKey
	}
	if dir == "" {
		return "", errors.New("no directory for the auth key")
	}
	f, err := os.CreateTemp(dir, KeyFiles)
	if err != nil {
		return "", err
	}
	_, werr := f.WriteString(key)
	if err := errors.Join(werr, f.Close()); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// redact strikes the auth key, and anything shaped like a Tailscale key, out
// of err. up reads the key from a file, so it is in an error only if up quotes
// it; the errors go to the audit log, the journal and the caller.
func redact(err error, authKey string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	out := msg
	if authKey != "" {
		out = strings.ReplaceAll(out, authKey, "…")
	}
	out = tsKey.ReplaceAllString(out, "…")
	if out == msg {
		return err
	}
	return errors.New(out)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return procgroup.Command(ctx, name, args...).CombinedOutput()
}

func (execRunner) Stream(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error) {
	cmd := procgroup.Command(ctx, name, args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	wait := func() error {
		err := cmd.Wait()
		if err != nil && errBuf.Len() > 0 {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(errBuf.String()))
		}
		return err
	}
	return out, wait, nil
}
