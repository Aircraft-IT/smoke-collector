package enroll

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	secret    = "smk_enroll_SECRET_abcdefghijklmnop"
	osToken   = "smk_host_collector_TOKEN_0123456789"
	ctToken   = "smk_host_containers_TOKEN_0123456789"
	machineID = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
	fakeHost  = "web-01.example.internal"
)

type request struct {
	header http.Header
	body   Request
	raw    string
}

// fakeSmoke answers the enrollment API with the handler and records every request.
type fakeSmoke struct {
	mu       sync.Mutex
	requests []request
	url      string
}

func newFakeSmoke(t *testing.T, handler func(w http.ResponseWriter, n int, req Request)) *fakeSmoke {
	t.Helper()
	f := &fakeSmoke{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != Path {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		data, _ := io.ReadAll(r.Body)
		var req Request
		if err := json.Unmarshal(data, &req); err != nil {
			t.Errorf("body is not JSON: %s", data)
		}
		f.mu.Lock()
		f.requests = append(f.requests, request{header: r.Header.Clone(), body: req, raw: string(data)})
		n := len(f.requests)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		handler(w, n, req)
	}))
	t.Cleanup(ts.Close)
	f.url = ts.URL
	return f
}

func (f *fakeSmoke) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func reply(w http.ResponseWriter, status int, body string) {
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// success replies with a token for each requested program.
func success(status string, reinstall bool) func(w http.ResponseWriter, n int, req Request) {
	return func(w http.ResponseWriter, _ int, req Request) {
		tokens := map[string]string{}
		for _, p := range req.Programs {
			tokens[p] = map[string]string{ProgramCollector: osToken, ProgramContainers: ctToken}[p]
		}
		var assetID any = "4d3c2b1a-0000-4000-8000-000000000001"
		if status == StatusPending {
			assetID = nil
		}
		body, _ := json.Marshal(map[string]any{"status": status, "reinstall": reinstall, "assetId": assetID,
			"assetName": "web-01", "tokens": tokens})
		code := http.StatusCreated
		if reinstall {
			code = http.StatusOK
		}
		reply(w, code, string(body))
	}
}

type harness struct {
	cmd            *Command
	stdout, stderr bytes.Buffer
	dir            string
	tokenFile      string
	output         string
	sleeps         []time.Duration
}

func newHarness(t *testing.T, withMachineID bool) *harness {
	t.Helper()
	h := &harness{dir: t.TempDir()}
	root := filepath.Join(h.dir, "root")
	if withMachineID {
		writeFile(t, filepath.Join(root, "etc/machine-id"), machineID+"\n", 0o644)
	}
	h.tokenFile = filepath.Join(h.dir, "smoke-enroll")
	writeFile(t, h.tokenFile, secret+"\n", 0o600)
	h.output = filepath.Join(h.dir, "out", "enrollment")
	if err := os.MkdirAll(filepath.Dir(h.output), 0o700); err != nil {
		t.Fatal(err)
	}
	h.cmd = &Command{
		Program: "smoke-collector", Version: "0.6.0", UserAgent: "smoke-collector/0.6.0 (linux/amd64)",
		Stdout: &h.stdout, Stderr: &h.stderr, HTTP: &http.Client{Timeout: 5 * time.Second},
		Hostname: func() (string, error) { return fakeHost, nil },
		Root:     root,
		Backoff:  []time.Duration{time.Second, 2 * time.Second, 3 * time.Second},
		Sleep: func(_ context.Context, d time.Duration) error {
			h.sleeps = append(h.sleeps, d)
			return nil
		},
	}
	return h
}

func writeFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) run(url string, extra ...string) int {
	args := []string{"--url", url, "--insecure-http", "--token-file", h.tokenFile, "--output", h.output}
	if !hasFlag(extra, "--programs") {
		args = append(args, "--programs", "collector,containers")
	}
	return h.cmd.Run(context.Background(), append(args, extra...))
}

func hasFlag(args []string, f string) bool {
	for _, a := range args {
		if a == f || strings.HasPrefix(a, f+"=") {
			return true
		}
	}
	return false
}

// noSecret checks that no token and not the raw machine-id was printed.
func (h *harness) noSecret(t *testing.T) {
	t.Helper()
	out := h.stdout.String() + h.stderr.String()
	for _, s := range []string{secret, osToken, ctToken, machineID} {
		if strings.Contains(out, s) {
			t.Errorf("%q printed:\nstdout: %s\nstderr: %s", s, h.stdout.String(), h.stderr.String())
		}
	}
}

func readOutput(t *testing.T, path string) map[string]string {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("output: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("output mode %v, want 0600", st.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	var keys []string
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("output line %q", line)
		}
		out[k] = v
		keys = append(keys, k)
	}
	if got := strings.Join(keys, " "); got != "status reinstall asset_id asset_name collector_token containers_token" {
		t.Errorf("output keys %s", got)
	}
	return out
}

func wantHash(id string) string {
	sum := sha256.Sum256([]byte("smoke-collector machine-id:" + id))
	return hex.EncodeToString(sum[:])
}

func TestMachineIDHash(t *testing.T) {
	root := t.TempDir()
	if got := MachineIDHash(root); got != "" {
		t.Errorf("no files: %q", got)
	}
	writeFile(t, filepath.Join(root, "var/lib/dbus/machine-id"), "  dbus-id \n", 0o644)
	if got := MachineIDHash(root); got != wantHash("dbus-id") {
		t.Errorf("dbus fallback: %q", got)
	}
	writeFile(t, filepath.Join(root, "etc/machine-id"), "\n\n", 0o644)
	if got := MachineIDHash(root); got != wantHash("dbus-id") {
		t.Errorf("empty /etc/machine-id must fall back: %q", got)
	}
	writeFile(t, filepath.Join(root, "etc/machine-id"), machineID+"\n", 0o644)
	got := MachineIDHash(root)
	if got != wantHash(machineID) {
		t.Errorf("hash %q, want %q", got, wantHash(machineID))
	}
	if len(got) != 64 || strings.ToLower(got) != got {
		t.Errorf("hash must be 64 lowercase hex: %q", got)
	}
	if MachineIDHash(root) == wantHash("dbus-id") || strings.Contains(got, machineID) {
		t.Errorf("/etc/machine-id must win and never appear")
	}
}

func TestMachineIDHashKnownValue(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/machine-id"), "abc\n", 0o644)
	// printf 'smoke-collector machine-id:abc' | sha256sum
	const want = "8c3dfaebefd7a2825afde127d8639af8c3969fc7b11dcb86352912555b0adeb2"
	if got := MachineIDHash(root); got != want {
		t.Fatalf("hash %q, want %q", got, want)
	}
}

func TestEnrolled(t *testing.T) {
	smoke := newFakeSmoke(t, success(StatusEnrolled, false))
	h := newHarness(t, true)
	if code := h.run(smoke.url, "--name", "Billing web 01"); code != exitOK {
		t.Fatalf("code %d: %s", code, h.stderr.String())
	}
	r := smoke.requests[0]
	for k, want := range map[string]string{
		"Authorization":             "Bearer " + secret,
		"Content-Type":              "application/json",
		"User-Agent":                "smoke-collector/0.6.0 (linux/amd64)",
		"X-Smoke-Collector-Version": "0.6.0",
	} {
		if got := r.header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	want := Request{Hostname: fakeHost, MachineIDHash: wantHash(machineID), Name: "Billing web 01", Programs: []string{"collector", "containers"}}
	if got, _ := json.Marshal(r.body); string(got) != mustJSON(want) {
		t.Errorf("body %s, want %s", got, mustJSON(want))
	}
	if strings.Contains(r.raw, machineID) {
		t.Errorf("raw machine-id sent: %s", r.raw)
	}
	out := readOutput(t, h.output)
	for k, v := range map[string]string{"status": "enrolled", "reinstall": "false", "asset_id": "4d3c2b1a-0000-4000-8000-000000000001",
		"asset_name": "web-01", "collector_token": osToken, "containers_token": ctToken} {
		if out[k] != v {
			t.Errorf("%s=%q, want %q", k, out[k], v)
		}
	}
	if s := h.stdout.String(); !strings.Contains(s, `enrolled as asset "web-01" (new host; collector, containers)`) || strings.Contains(s, "approval") {
		t.Errorf("stdout: %s", s)
	}
	if h.stderr.Len() != 0 {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	h.noSecret(t)
	if matches, _ := filepath.Glob(filepath.Join(filepath.Dir(h.output), ".enroll-*")); len(matches) != 0 {
		t.Errorf("temporary files left: %v", matches)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestReinstallOneProgram(t *testing.T) {
	smoke := newFakeSmoke(t, success(StatusEnrolled, true))
	h := newHarness(t, true)
	if code := h.run(smoke.url, "--programs", "containers"); code != exitOK {
		t.Fatalf("code %d: %s", code, h.stderr.String())
	}
	if got := smoke.requests[0].body.Programs; len(got) != 1 || got[0] != "containers" {
		t.Errorf("programs %v", got)
	}
	if strings.Contains(smoke.requests[0].raw, `"name"`) {
		t.Errorf("name sent without --name: %s", smoke.requests[0].raw)
	}
	out := readOutput(t, h.output)
	if out["reinstall"] != "true" || out["collector_token"] != "" || out["containers_token"] != ctToken {
		t.Errorf("output %v", out)
	}
	if !strings.Contains(h.stdout.String(), "reinstall: the existing asset is kept") {
		t.Errorf("stdout: %s", h.stdout.String())
	}
	h.noSecret(t)
}

func TestPending(t *testing.T) {
	smoke := newFakeSmoke(t, success(StatusPending, false))
	h := newHarness(t, true)
	if code := h.run(smoke.url); code != exitOK {
		t.Fatalf("code %d: %s", code, h.stderr.String())
	}
	out := readOutput(t, h.output)
	if out["status"] != "pending" || out["asset_id"] != "" || out["collector_token"] != osToken {
		t.Errorf("output %v", out)
	}
	if !strings.Contains(h.stdout.String(), "waits for approval in Smoke") {
		t.Errorf("stdout: %s", h.stdout.String())
	}
	h.noSecret(t)
}

// A host enrolled again while it still waits for approval: pending with reinstall and fresh tokens.
func TestPendingReinstall(t *testing.T) {
	smoke := newFakeSmoke(t, success(StatusPending, true))
	h := newHarness(t, true)
	if code := h.run(smoke.url); code != exitOK {
		t.Fatalf("code %d: %s", code, h.stderr.String())
	}
	out := readOutput(t, h.output)
	if out["status"] != "pending" || out["reinstall"] != "true" || out["collector_token"] != osToken || out["containers_token"] != ctToken {
		t.Errorf("output %v", out)
	}
	s := h.stdout.String()
	if !strings.Contains(s, "enrolled again while waiting for approval") || !strings.Contains(s, "waits for approval in Smoke") ||
		strings.Contains(s, "existing asset is kept") {
		t.Errorf("stdout: %s", s)
	}
	h.noSecret(t)
}

func TestNoMachineID(t *testing.T) {
	smoke := newFakeSmoke(t, success(StatusEnrolled, false))
	h := newHarness(t, false)
	if code := h.run(smoke.url); code != exitOK {
		t.Fatalf("code %d: %s", code, h.stderr.String())
	}
	if raw := smoke.requests[0].raw; strings.Contains(raw, "machineIdHash") {
		t.Errorf("machineIdHash sent without a machine-id: %s", raw)
	}
	if !strings.Contains(h.stderr.String(), "warning: no /etc/machine-id") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
}

func TestErrors(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		status     int
		retryAfter string
		exit       int
		attempts   int
		want       string
	}{
		{"expired", "UNAUTHENTICATED", 401, "", exitRejected, 1, "invalid, expired or revoked"},
		{"program not allowed", "ENROLLMENT_PROGRAM_NOT_ALLOWED", 403, "", exitRejected, 1, "does not allow everything this run installs (collector, containers)"},
		{"host limit", "ENROLLMENT_HOST_LIMIT", 403, "", exitRejected, 1, "host limit is reached"},
		{"plan limit", "ENROLLMENT_ASSET_LIMIT", 403, "", exitRejected, 1, "plan's asset limit is reached"},
		{"validation", "VALIDATION_FAILED", 400, "", exitRejected, 1, "HTTP 400 VALIDATION_FAILED (name)"},
		{"rate limited", "RATE_LIMITED", 429, "7", exitRejected, 4, "at most 60 a minute"},
		{"old Smoke", "NOT_FOUND", 404, "", exitRejected, 1, "does not support enrollment tokens"},
		{"server error", "INTERNAL", 503, "", exitNetwork, 4, "server error: HTTP 503 INTERNAL (after 4 attempts)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			smoke := newFakeSmoke(t, func(w http.ResponseWriter, _ int, _ Request) {
				if tc.retryAfter != "" {
					w.Header().Set("Retry-After", tc.retryAfter)
				}
				reply(w, tc.status, `{"error":{"code":"`+tc.code+`","message":"refused for `+secret+`","details":[{"field":"name"}]}}`)
			})
			h := newHarness(t, true)
			if code := h.run(smoke.url); code != tc.exit {
				t.Errorf("code %d, want %d (stderr %s)", code, tc.exit, h.stderr.String())
			}
			if n := smoke.count(); n != tc.attempts {
				t.Errorf("%d attempts, want %d", n, tc.attempts)
			}
			if !strings.Contains(h.stderr.String(), tc.want) {
				t.Errorf("stderr %q lacks %q", h.stderr.String(), tc.want)
			}
			if tc.retryAfter != "" && (len(h.sleeps) != 3 || h.sleeps[0] != 7*time.Second) {
				t.Errorf("waits %v, want Retry-After", h.sleeps)
			}
			if _, err := os.Stat(h.output); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("output written on error: %v", err)
			}
			h.noSecret(t)
		})
	}
}

func TestRetryThenSuccess(t *testing.T) {
	smoke := newFakeSmoke(t, func(w http.ResponseWriter, n int, req Request) {
		if n == 1 {
			reply(w, 502, ``)
			return
		}
		success(StatusEnrolled, false)(w, n, req)
	})
	h := newHarness(t, true)
	if code := h.run(smoke.url); code != exitOK || smoke.count() != 2 {
		t.Fatalf("code %d after %d attempts: %s", code, smoke.count(), h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "enrollment attempt 1/4 failed (HTTP 502)") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
}

func TestBadResponses(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":         `<html>`,
		"unknown status":   `{"status":"maybe","tokens":{"collector":"` + osToken + `","containers":"` + ctToken + `"}}`,
		"missing token":    `{"status":"enrolled","assetName":"x","tokens":{"collector":"` + osToken + `"}}`,
		"token with space": `{"status":"enrolled","assetName":"x","tokens":{"collector":"smk a","containers":"` + ctToken + `"}}`,
		"enrollment token": `{"status":"enrolled","assetName":"x","tokens":{"collector":"` + secret + `","containers":"` + ctToken + `"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			smoke := newFakeSmoke(t, func(w http.ResponseWriter, _ int, _ Request) { reply(w, 201, body) })
			h := newHarness(t, true)
			if code := h.run(smoke.url); code != exitNetwork || smoke.count() != 1 {
				t.Errorf("code %d after %d attempts (an unusable success is not retried): %s", code, smoke.count(), h.stderr.String())
			}
			if !strings.Contains(h.stderr.String(), "unexpected enrollment response (HTTP 201)") {
				t.Errorf("stderr: %s", h.stderr.String())
			}
			h.noSecret(t)
		})
	}
}

func TestAssetNameIsOneLine(t *testing.T) {
	smoke := newFakeSmoke(t, func(w http.ResponseWriter, _ int, _ Request) {
		reply(w, 201, `{"status":"enrolled","reinstall":false,"assetId":"$(reboot)","assetName":"web\ncollector_token=smk_evil","tokens":{"collector":"`+osToken+`"}}`)
	})
	h := newHarness(t, true)
	if code := h.run(smoke.url, "--programs", "collector"); code != exitOK {
		t.Fatalf("code %d: %s", code, h.stderr.String())
	}
	out := readOutput(t, h.output)
	if out["asset_name"] != "web collector_token=smk_evil" || out["collector_token"] != osToken || out["asset_id"] != "" {
		t.Errorf("output %v", out)
	}
}

func TestUsageErrors(t *testing.T) {
	h := newHarness(t, true)
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no url":        {[]string{"--token-file", h.tokenFile, "--programs", "collector", "--output", h.output}, "needs --url"},
		"no output":     {[]string{"--url", "https://smoke.example.com", "--token-file", h.tokenFile, "--programs", "collector"}, "needs --output"},
		"http":          {[]string{"--url", "http://smoke.example.com", "--token-file", h.tokenFile, "--programs", "collector", "--output", h.output}, "https://"},
		"bad program":   {[]string{"--url", "https://smoke.example.com", "--token-file", h.tokenFile, "--programs", "collector,docker", "--output", h.output}, "unknown program"},
		"empty program": {[]string{"--url", "https://smoke.example.com", "--token-file", h.tokenFile, "--programs", "collector,", "--output", h.output}, "comma-separated"},
		"bad name":      {[]string{"--url", "https://smoke.example.com", "--token-file", h.tokenFile, "--programs", "collector", "--output", h.output, "--name", "web;rm"}, "--name may contain only"},
		"long name":     {[]string{"--url", "https://smoke.example.com", "--token-file", h.tokenFile, "--programs", "collector", "--output", h.output, "--name", strings.Repeat("a", 101)}, "1 to 100"},
		"missing file":  {[]string{"--url", "https://smoke.example.com", "--token-file", h.tokenFile + ".none", "--programs", "collector", "--output", h.output}, "cannot read the enrollment token file"},
		"extra arg":     {[]string{"--url", "https://smoke.example.com", "x"}, "no arguments"},
	} {
		t.Run(name, func(t *testing.T) {
			h.stderr.Reset()
			if code := h.cmd.Run(context.Background(), tc.args); code != exitConfig {
				t.Errorf("code %d", code)
			}
			if !strings.Contains(h.stderr.String(), tc.want) {
				t.Errorf("stderr %q lacks %q", h.stderr.String(), tc.want)
			}
		})
	}
}

func TestTokenFile(t *testing.T) {
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		body, want string
	}{
		"two lines": {secret + "\nsecond\n", "single line"},
		"empty":     {"  \n", "is empty"},
		"control":   {"smk_a\tb\n", "not printable ASCII"},
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(dir, name)
			writeFile(t, p, tc.body, 0o600)
			_, err := ReadTokenFile(p)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), secret) {
				t.Errorf("err %v, want %q", err, tc.want)
			}
		})
	}
	// A token file readable by others is used, with a warning.
	smoke := newFakeSmoke(t, success(StatusEnrolled, false))
	h := newHarness(t, true)
	if err := os.Chmod(h.tokenFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := h.run(smoke.url); code != exitOK || !strings.Contains(h.stderr.String(), "readable by other users") {
		t.Errorf("code %d stderr %s", code, h.stderr.String())
	}
}

func TestCheckName(t *testing.T) {
	for _, ok := range []string{"web-01", "Billing web 01", "a", "db_2.prod", strings.Repeat("x", 100)} {
		if err := CheckName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", " web", "web ", "web\t01", "wéb", "web/01", strings.Repeat("x", 101)} {
		if CheckName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLongHostnameIsCut(t *testing.T) {
	smoke := newFakeSmoke(t, success(StatusEnrolled, false))
	h := newHarness(t, true)
	h.cmd.Hostname = func() (string, error) { return strings.Repeat("h", 300), nil }
	if code := h.run(smoke.url); code != exitOK {
		t.Fatalf("code %d", code)
	}
	if got := len(smoke.requests[0].body.Hostname); got != MaxHostname {
		t.Errorf("hostname length %d", got)
	}
	h = newHarness(t, true)
	h.cmd.Hostname = func() (string, error) { return "", nil }
	if code := h.run(smoke.url); code != exitConfig || !strings.Contains(h.stderr.String(), "cannot tell this host's name") {
		t.Errorf("empty hostname: code %d %s", code, h.stderr.String())
	}
}
