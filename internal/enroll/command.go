package enroll

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aircraft-it/smoke-collector/internal/config"
)

// Exit codes of the enroll command (the same as run's).
const (
	exitOK       = 0
	exitConfig   = 1
	exitRejected = 3
	exitNetwork  = 4
)

// Usage is the enroll line of each program's usage text (%[1]s is the program name).
const Usage = `  %[1]s enroll --url URL --token-file FILE --programs collector,containers
      --output FILE [--name NAME] [--insecure-http]
      Exchange a project enrollment token (in FILE, one line) for this host's own
      tokens: sends the hostname, a SHA-256 hash of /etc/machine-id (never the
      machine-id itself) and the programs; writes status, reinstall, asset_id,
      asset_name, collector_token and containers_token to --output (mode 0600).
      install.sh --enroll-token-file runs this; tokens are never printed.
`

// Command is the enroll subcommand, shared by smoke-collector and smoke-container-collector.
type Command struct {
	// Program is the name used in messages (smoke-collector, smoke-container-collector).
	Program   string
	Version   string
	UserAgent string
	Stdout    io.Writer
	Stderr    io.Writer
	HTTP      *http.Client
	// Hostname returns the hostname (os.Hostname when nil).
	Hostname func() (string, error)
	// Root is prefixed to the machine-id paths ("" in production).
	Root string
	// Backoff and Sleep replace the client's (tests).
	Backoff []time.Duration
	Sleep   func(ctx context.Context, d time.Duration) error
}

// Run runs `enroll args...` and returns the exit code: 0 enrolled (or pending approval),
// 1 usage or configuration error, 3 refused by Smoke, 4 network or server error.
func (c *Command) Run(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(c.Stderr)
	url := fs.String("url", "", "Smoke address (https://)")
	tokenFile := fs.String("token-file", "", "file holding the enrollment token")
	name := fs.String("name", "", "asset name (default: the hostname)")
	programsFlag := fs.String("programs", "", "comma-separated: collector, containers")
	output := fs.String("output", "", "file to write the result to (mode 0600)")
	insecureHTTP := fs.Bool("insecure-http", false, "allow an http:// url for localhost (testing only)")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	if fs.NArg() > 0 {
		c.errorf("enroll takes no arguments")
		return exitConfig
	}
	for _, req := range []struct{ flag, v string }{{"--url", *url}, {"--token-file", *tokenFile}, {"--programs", *programsFlag}, {"--output", *output}} {
		if req.v == "" {
			c.errorf("enroll needs %s", req.flag)
			return exitConfig
		}
	}
	endpoint, err := config.EndpointFor(strings.TrimSpace(*url), *insecureHTTP, Path)
	if err != nil {
		c.errorf("%v", err)
		return exitConfig
	}
	programs, err := ParsePrograms(*programsFlag)
	if err != nil {
		c.errorf("%v", err)
		return exitConfig
	}
	if *name != "" {
		if err := CheckName(*name); err != nil {
			c.errorf("%v", err)
			return exitConfig
		}
	}
	token, err := ReadTokenFile(*tokenFile)
	if err != nil {
		c.errorf("%v", err)
		return exitConfig
	}
	if st, err := os.Stat(*tokenFile); err == nil && st.Mode().Perm()&0o007 != 0 {
		c.errorf("warning: %s is readable by other users; the deployment tool should write it with mode 0600", *tokenFile)
	}
	hostnameFn := c.Hostname
	if hostnameFn == nil {
		hostnameFn = os.Hostname
	}
	host, err := hostnameFn()
	host = strings.TrimSpace(host)
	if err != nil || host == "" {
		c.errorf("cannot tell this host's name (os.Hostname); set a hostname first")
		return exitConfig
	}
	if len(host) > MaxHostname {
		host = host[:MaxHostname]
	}

	req := Request{Hostname: host, MachineIDHash: MachineIDHash(c.Root), Name: *name, Programs: programs}
	if req.MachineIDHash == "" {
		c.errorf("warning: no /etc/machine-id or /var/lib/dbus/machine-id; Smoke tells reinstalls apart by the hostname only")
	}
	client := &Client{
		Endpoint: endpoint, Token: token, Version: c.Version, UserAgent: c.UserAgent, HTTP: c.HTTP,
		Backoff: c.Backoff, Sleep: c.Sleep,
		Logf: func(format string, args ...any) { c.errorf(format, args...) },
	}
	res, err := client.Enroll(ctx, req)
	var rejected *RejectedError
	switch {
	case err == nil:
	case errors.As(err, &rejected):
		c.errorf("%v", err)
		return exitRejected
	default:
		c.errorf("%v", err)
		return exitNetwork
	}
	if err := WriteOutput(*output, res); err != nil {
		c.errorf("%v (the tokens were issued; run enroll again to get new ones)", err)
		return exitConfig
	}

	kind := "new host"
	switch {
	case res.Reinstall && res.Status == StatusPending:
		// A host enrolled again while it still waits for approval: new tokens, the older ones revoked.
		kind = "enrolled again while waiting for approval: new tokens, the older ones are revoked"
	case res.Reinstall:
		kind = "reinstall: the existing asset is kept"
	}
	asset := res.AssetName
	if asset == "" {
		asset = host
	}
	fmt.Fprintf(c.Stdout, "%s: enrolled as asset %q (%s; %s); tokens written to %s\n",
		c.Program, asset, kind, strings.Join(programs, ", "), *output)
	if res.Status == StatusPending {
		fmt.Fprintf(c.Stdout, "%s: this host waits for approval in Smoke; its reports are refused until an Admin approves it\n", c.Program)
	}
	return exitOK
}

func (c *Command) errorf(format string, args ...any) {
	fmt.Fprintf(c.Stderr, c.Program+": "+format+"\n", args...)
}
