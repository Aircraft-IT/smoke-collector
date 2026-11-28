// Package enroll exchanges a project enrollment token for this host's own collector tokens
// (spec FR-COL-18 to 20): POST /api/v1/collector/enroll with the hostname, a SHA-256 hash of the
// machine-id and the programs to install. Smoke creates the host asset (or finds it again on a
// reinstall) and answers with one upload token per program. install.sh runs the enroll command of
// whichever binary it downloaded and writes the tokens into each program's configuration.
//
// Both the enrollment token and the issued tokens are secrets: they are only ever placed in the
// Authorization header or in the output file (mode 0600). Errors and log lines never contain
// them; text from the server is scrubbed of the enrollment token. The raw machine-id is never
// sent or printed, only its hash.
package enroll

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aircraft-it/smoke-collector/internal/config"
)

const (
	// Path is the enrollment API, relative to the Smoke URL.
	Path = "/api/v1/collector/enroll"

	// The programs a host can enroll for (the programs field and the tokens keys).
	ProgramCollector  = "collector"  // smoke-collector: OS packages and lockfiles (inventory:write)
	ProgramContainers = "containers" // smoke-container-collector (containers:write)

	// MaxHostname is the longest hostname sent (longer ones are cut).
	MaxHostname = 253
	// MaxName is the longest --name.
	MaxName = 100

	// Status values of a successful enrollment.
	StatusEnrolled = "enrolled"
	StatusPending  = "pending" // tokens issued, reports refused until an Admin approves

	machineIDPrefix   = "smoke-collector machine-id:"
	maxMachineIDBytes = 4096
	maxTokenFileBytes = 4096
	maxResponseBytes  = 64 << 10
	maxRetryAfter     = 2 * time.Minute
	maxAssetName      = 200
)

// programOrder is the canonical order of the programs list.
var programOrder = []string{ProgramCollector, ProgramContainers}

// MachineIDFiles are read in this order; the first non-empty one is used.
var MachineIDFiles = []string{"/etc/machine-id", "/var/lib/dbus/machine-id"}

// DefaultBackoff is the wait before retries 1, 2 and 3 after a network error, a 5xx or a 429
// without Retry-After.
var DefaultBackoff = []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second}

// MachineIDHash is the lowercase hex SHA-256 of "smoke-collector machine-id:" followed by the
// trimmed contents of /etc/machine-id (else /var/lib/dbus/machine-id) under root ("" is /).
// It is "" when neither file exists or both are empty.
func MachineIDHash(root string) string {
	for _, p := range MachineIDFiles {
		data, err := readLimited(filepath.Join(root, p), maxMachineIDBytes)
		if err != nil {
			continue
		}
		id := strings.TrimSpace(string(data))
		if id == "" {
			continue
		}
		sum := sha256.Sum256([]byte(machineIDPrefix + id))
		return hex.EncodeToString(sum[:])
	}
	return ""
}

func readLimited(path string, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, n))
}

// ParsePrograms parses a comma-separated, non-empty subset of collector and containers
// (blanks around items are ignored, duplicates merged). The result is in canonical order.
func ParsePrograms(v string) ([]string, error) {
	set := map[string]bool{}
	for _, item := range strings.Split(v, ",") {
		switch item = strings.TrimSpace(item); item {
		case ProgramCollector, ProgramContainers:
			set[item] = true
		case "":
			return nil, errors.New("--programs needs a comma-separated list of collector, containers")
		default:
			return nil, fmt.Errorf("--programs: unknown program %q (known: collector, containers)", clip(item, 32))
		}
	}
	var out []string
	for _, p := range programOrder {
		if set[p] {
			out = append(out, p)
		}
	}
	return out, nil
}

// CheckName checks a --name: 1 to 100 characters, letters, digits, . _ - and spaces, not starting
// or ending with a space.
func CheckName(n string) error {
	if n == "" || len(n) > MaxName {
		return fmt.Errorf("--name must be 1 to %d characters", MaxName)
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == ' '
		if !ok {
			return errors.New("--name may contain only letters, digits, . _ - and spaces")
		}
	}
	if n[0] == ' ' || n[len(n)-1] == ' ' {
		return errors.New("--name must not start or end with a space")
	}
	return nil
}

// ReadTokenFile reads the enrollment token: a single line, blanks around it removed, checked
// with config.CheckToken. Errors never contain the file's contents.
func ReadTokenFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return "", fmt.Errorf("cannot read the enrollment token file %s: %v", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("cannot read the enrollment token file %s", path)
	}
	if len(data) > maxTokenFileBytes {
		return "", fmt.Errorf("the enrollment token file %s is larger than %d bytes", path, maxTokenFileBytes)
	}
	t := strings.TrimSpace(string(data))
	switch {
	case t == "":
		return "", fmt.Errorf("the enrollment token file %s is empty", path)
	case strings.ContainsAny(t, "\r\n"):
		return "", fmt.Errorf("the enrollment token file %s must hold a single line", path)
	}
	if err := config.CheckToken(t); err != nil {
		return "", fmt.Errorf("the enrollment token in %s: %v", path, err)
	}
	return t, nil
}

// Request is the enrollment request body.
type Request struct {
	Hostname      string   `json:"hostname"`
	MachineIDHash string   `json:"machineIdHash,omitempty"`
	Name          string   `json:"name,omitempty"`
	Programs      []string `json:"programs"`
}

// Result is a successful enrollment.
type Result struct {
	HTTPStatus int
	Status     string // StatusEnrolled or StatusPending
	Reinstall  bool
	AssetID    string // "" when Smoke sent null (pending)
	AssetName  string
	// Tokens has one token per requested program.
	Tokens map[string]string
}

// RejectedError is a 4xx (or unexpected 3xx) response: not retried (429 only after the retries),
// exit code 3.
type RejectedError struct {
	HTTPStatus int
	Code       string   // error.code, e.g. ENROLLMENT_HOST_LIMIT
	Message    string   // error.message (scrubbed)
	Issues     []string // error.details[].issue or .field
	RetryAfter time.Duration
	Programs   []string // the programs asked for, for ENROLLMENT_PROGRAM_NOT_ALLOWED
}

func (e *RejectedError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "enrollment refused: HTTP %d", e.HTTPStatus)
	if e.Code != "" {
		b.WriteString(" " + e.Code)
	}
	if len(e.Issues) > 0 {
		b.WriteString(" (" + strings.Join(e.Issues, ", ") + ")")
	}
	if e.Message != "" {
		b.WriteString(": " + e.Message)
	}
	if e.RetryAfter > 0 {
		fmt.Fprintf(&b, "; retry after %s", e.RetryAfter.Round(time.Second))
	}
	if h := e.hint(); h != "" {
		b.WriteString(" — " + h)
	}
	return b.String()
}

// hint explains the refusal in plain words: by error code first, then by HTTP status.
func (e *RejectedError) hint() string {
	switch e.Code {
	case "UNAUTHENTICATED":
		return "the enrollment token is invalid, expired or revoked; create a new enrollment token on the project page in Smoke"
	case "ENROLLMENT_PROGRAM_NOT_ALLOWED":
		return "the enrollment token does not allow everything this run installs (" + strings.Join(e.Programs, ", ") +
			"); use an enrollment token that allows it, or change --scan"
	case "ENROLLMENT_HOST_LIMIT":
		return "the enrollment token's host limit is reached; raise the limit or create a new enrollment token on the project page"
	case "ENROLLMENT_ASSET_LIMIT":
		return "the plan's asset limit is reached, so no asset was created (Owners and Admins are notified); remove unused assets or upgrade the plan"
	case "VALIDATION_FAILED":
		return "Smoke did not accept the hostname, --name or programs"
	case "RATE_LIMITED":
		return "too many enrollments with this token right now (at most 60 a minute); run again later"
	}
	switch e.HTTPStatus {
	case http.StatusUnauthorized:
		return "the enrollment token is invalid, expired or revoked"
	case http.StatusForbidden:
		return "the token cannot enroll hosts (it must be a project enrollment token)"
	case http.StatusNotFound:
		return "this Smoke does not support enrollment tokens yet (update Smoke), or url is not the Smoke address"
	case http.StatusTooManyRequests:
		return "too many enrollments right now; run again later"
	}
	return ""
}

// ServerError is a network error or 5xx after all retries, or a success response that cannot be
// used: exit code 4.
type ServerError struct {
	HTTPStatus int // 0 for network errors and unusable responses
	Code       string
	Attempts   int
	Err        error
}

func (e *ServerError) Error() string {
	switch {
	case e.HTTPStatus >= 200 && e.HTTPStatus < 300:
		return fmt.Sprintf("unexpected enrollment response (HTTP %d): %v", e.HTTPStatus, e.Err)
	case e.HTTPStatus != 0:
		s := fmt.Sprintf("server error: HTTP %d", e.HTTPStatus)
		if e.Code != "" {
			s += " " + e.Code
		}
		return fmt.Sprintf("%s (after %d attempts)", s, e.Attempts)
	default:
		return fmt.Sprintf("network error: %v (after %d attempts)", e.Err, e.Attempts)
	}
}

func (e *ServerError) Unwrap() error { return e.Err }

// Client calls the enrollment API.
type Client struct {
	// Endpoint is the full enrollment URL (config.EndpointFor with Path).
	Endpoint string
	// Token is the enrollment token.
	Token string
	// Version and UserAgent are sent as X-Smoke-Collector-Version and User-Agent.
	Version   string
	UserAgent string
	HTTP      *http.Client
	// Backoff lists the waits between attempts; its length is the number of retries.
	Backoff []time.Duration
	// Sleep waits (replaced in tests). It returns ctx.Err() when the context ends first.
	Sleep func(ctx context.Context, d time.Duration) error
	// Logf reports retries. May be nil.
	Logf func(format string, args ...any)
}

// Enroll sends req. Network errors, 5xx and 429 are retried; other 4xx are not.
func (c *Client) Enroll(ctx context.Context, req Request) (*Result, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	backoff := c.Backoff
	if backoff == nil {
		backoff = DefaultBackoff
	}
	sleep := c.Sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	attempts := len(backoff) + 1
	for attempt := 1; ; attempt++ {
		res, retryAfter, err := c.once(ctx, body, req.Programs)
		var se *ServerError
		var re *RejectedError
		switch {
		case err == nil || ctx.Err() != nil:
			return res, err
		case errors.As(err, &se) && se.HTTPStatus >= 200 && se.HTTPStatus < 300:
			return nil, err // an unusable success response: retrying would enroll again
		case errors.As(err, &se):
			se.Attempts = attempt
		case errors.As(err, &re) && re.HTTPStatus == http.StatusTooManyRequests:
		default:
			return nil, err
		}
		if attempt >= attempts {
			return nil, err
		}
		wait := jitter(backoff[attempt-1])
		if retryAfter > 0 {
			wait = min(retryAfter, maxRetryAfter)
		}
		c.logf("enrollment attempt %d/%d failed (%s); retrying in %s", attempt, attempts, short(err), wait.Round(time.Second))
		if sleep(ctx, wait) != nil {
			return nil, err
		}
	}
}

func short(err error) string {
	var se *ServerError
	var re *RejectedError
	switch {
	case errors.As(err, &re):
		return "HTTP " + strconv.Itoa(re.HTTPStatus)
	case errors.As(err, &se) && se.HTTPStatus != 0:
		return "HTTP " + strconv.Itoa(se.HTTPStatus)
	case errors.As(err, &se):
		return se.Err.Error()
	}
	return err.Error()
}

// once makes one attempt; it returns the Retry-After of a 429 or 5xx.
func (c *Client) once(ctx context.Context, body []byte, programs []string) (*Result, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("building the request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("X-Smoke-Collector-Version", c.Version)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, &ServerError{Err: errors.New(c.scrub(err.Error()))}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, 0, &ServerError{Err: fmt.Errorf("reading the response: %s", c.scrub(err.Error()))}
	}
	ra := retryAfter(resp.Header.Get("Retry-After"))
	switch s := resp.StatusCode; {
	case s == http.StatusOK || s == http.StatusCreated:
		res, err := c.parseResult(data, programs)
		if err != nil {
			return nil, 0, &ServerError{HTTPStatus: s, Err: err}
		}
		res.HTTPStatus = s
		return res, 0, nil
	case s >= 200 && s < 300:
		return nil, 0, &ServerError{HTTPStatus: s, Err: errors.New("expected HTTP 200 or 201")}
	case s >= 500:
		code, _, _ := c.errorBody(data)
		return nil, ra, &ServerError{HTTPStatus: s, Code: code}
	case s >= 300 && s < 400:
		return nil, 0, &RejectedError{HTTPStatus: s, Message: "unexpected redirect; check url (it must be the Smoke address itself)"}
	default:
		code, msg, issues := c.errorBody(data)
		e := &RejectedError{HTTPStatus: s, Code: code, Message: msg, Issues: issues, Programs: programs}
		if s == http.StatusTooManyRequests {
			e.RetryAfter = ra
		}
		return nil, ra, e
	}
}

func (c *Client) parseResult(data []byte, programs []string) (*Result, error) {
	var body struct {
		Status    string            `json:"status"`
		Reinstall bool              `json:"reinstall"`
		AssetID   *string           `json:"assetId"`
		AssetName string            `json:"assetName"`
		Tokens    map[string]string `json:"tokens"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		return nil, errors.New("not the expected JSON")
	}
	res := &Result{Reinstall: body.Reinstall, Tokens: map[string]string{}}
	switch body.Status {
	case StatusEnrolled, StatusPending:
		res.Status = body.Status
	default:
		return nil, fmt.Errorf("unknown status %q", clip(c.scrub(body.Status), 32))
	}
	if body.AssetID != nil && isID(*body.AssetID) {
		res.AssetID = *body.AssetID
	}
	res.AssetName = clip(c.scrub(body.AssetName), maxAssetName)
	for _, p := range programs {
		t := body.Tokens[p]
		if t == "" {
			return nil, fmt.Errorf("no token for %s", p)
		}
		if err := config.CheckToken(t); err != nil {
			return nil, fmt.Errorf("the %s token: %v", p, err)
		}
		if t == c.Token {
			return nil, fmt.Errorf("the %s token is the enrollment token", p)
		}
		res.Tokens[p] = t
	}
	return res, nil
}

// isID accepts what an asset ID looks like (a UUID): hex digits and dashes, at most 64.
func isID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '-') {
			return false
		}
	}
	return true
}

// errorBody reads `{ "error": { "code", "message", "details": [{ "issue" | "field" }] } }`.
func (c *Client) errorBody(data []byte) (code, msg string, issues []string) {
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Details []struct {
				Issue string `json:"issue"`
				Field string `json:"field"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &body) != nil {
		return "", "", nil
	}
	for _, d := range body.Error.Details {
		v := d.Issue
		if v == "" {
			v = d.Field
		}
		if v != "" && len(issues) < 5 {
			issues = append(issues, c.scrub(clip(v, 64)))
		}
	}
	return c.scrub(clip(body.Error.Code, 64)), c.scrub(clip(body.Error.Message, 300)), issues
}

// scrub removes the enrollment token and control characters from text that will be printed.
func (c *Client) scrub(s string) string {
	if c.Token != "" {
		s = strings.ReplaceAll(s, c.Token, "[token]")
	}
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func (c *Client) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

// WriteOutput writes the result to path, mode 0600, as key=value lines for install.sh: status,
// reinstall, asset_id, asset_name, collector_token, containers_token (empty when not requested).
// The file is replaced atomically.
func WriteOutput(path string, r *Result) error {
	var b strings.Builder
	fmt.Fprintf(&b, "status=%s\n", r.Status)
	fmt.Fprintf(&b, "reinstall=%t\n", r.Reinstall)
	fmt.Fprintf(&b, "asset_id=%s\n", r.AssetID)
	fmt.Fprintf(&b, "asset_name=%s\n", oneLine(r.AssetName))
	fmt.Fprintf(&b, "collector_token=%s\n", r.Tokens[ProgramCollector])
	fmt.Fprintf(&b, "containers_token=%s\n", r.Tokens[ProgramContainers])

	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".enroll-*")
	if err != nil {
		return fmt.Errorf("cannot write %s: %v", path, unwrapPath(err))
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return fmt.Errorf("cannot write %s: %v", path, unwrapPath(err))
	}
	if _, err := io.WriteString(f, b.String()); err != nil {
		f.Close()
		return fmt.Errorf("cannot write %s: %v", path, unwrapPath(err))
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("cannot write %s: %v", path, unwrapPath(err))
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("cannot write %s: %v", path, unwrapPath(err))
	}
	ok = true
	return nil
}

func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func unwrapPath(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err
	}
	return err
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Do not cut a UTF-8 sequence in half.
	for n > 0 && s[n]&0xc0 == 0x80 {
		n--
	}
	return s[:n] + "…"
}

// retryAfter parses Retry-After (seconds or an HTTP date). Zero when absent or invalid.
func retryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 || n > 86400 {
			return 0
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// jitter spreads retries by ±20 %.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return d + time.Duration((rand.Float64()*0.4-0.2)*float64(d))
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
