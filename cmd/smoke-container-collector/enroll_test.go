package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aircraft-it/smoke-collector/internal/enroll"
)

// A host enrolled pending approval: ENROLLMENT_PENDING is not a failure (exit 0, one line).
func TestEnrollmentPending(t *testing.T) {
	e := &engine{}
	sock := e.start(t)
	smoke := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(403)
		io.WriteString(w, `{"error":{"code":"ENROLLMENT_PENDING","message":"This host is waiting for approval"}}`)
	}))
	defer smoke.Close()
	env := map[string]string{
		"SMOKE_CONTAINER_COLLECTOR_URL":         smoke.URL,
		"SMOKE_CONTAINER_COLLECTOR_TOKEN":       secret,
		"SMOKE_CONTAINER_COLLECTOR_DOCKER_HOST": "unix://" + sock,
	}
	h := newHarness(env)
	if code := h.app.main(context.Background(), []string{"run", "--insecure-http", "--config", "/nonexistent"}); code != exitOK {
		t.Fatalf("code %d, want 0: %s", code, h.stderr.String())
	}
	out := h.stdout.String()
	if strings.Count(out, "waiting for approval in Smoke") != 1 || strings.Count(out, "\n") != 1 || h.stderr.Len() != 0 {
		t.Errorf("stdout:\n%s\nstderr:\n%s", out, h.stderr.String())
	}
	h.noSecret(t)
}

func TestEnrollCommand(t *testing.T) {
	var gotUA string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.UserAgent()
		w.WriteHeader(201)
		io.WriteString(w, `{"status":"pending","reinstall":false,"assetId":null,"assetName":"web-01","tokens":{"collector":"smk_issued_collector_token_1234","containers":"smk_issued_containers_token_1234"}}`)
	}))
	defer ts.Close()
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enroll")
	if err := os.WriteFile(tokenFile, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(nil)
	h.app.newEnroll = func() *enroll.Command {
		return &enroll.Command{Program: program, Version: "0.6.0", UserAgent: "smoke-container-collector/0.6.0 (linux/amd64)",
			Stdout: &h.stdout, Stderr: &h.stderr, HTTP: ts.Client(), Root: dir,
			Hostname: func() (string, error) { return "web-01", nil }}
	}
	out := filepath.Join(dir, "result")
	code := h.app.main(context.Background(), []string{"enroll", "--url", ts.URL, "--insecure-http", "--token-file", tokenFile,
		"--programs", "containers,collector", "--output", out})
	if code != exitOK {
		t.Fatalf("code %d: %s", code, h.stderr.String())
	}
	data, _ := os.ReadFile(out)
	if !strings.Contains(string(data), "status=pending\n") || !strings.Contains(string(data), "containers_token=smk_issued_containers_token_1234\n") ||
		gotUA != "smoke-container-collector/0.6.0 (linux/amd64)" {
		t.Errorf("output %q, User-Agent %q", data, gotUA)
	}
	if s := h.stdout.String() + h.stderr.String(); strings.Contains(s, "smk_issued") || !strings.Contains(s, "waits for approval") {
		t.Errorf("output: %s", s)
	}
	h.noSecret(t)
	h.stdout.Reset()
	if code := h.app.main(context.Background(), []string{"help"}); code != exitOK || !strings.Contains(h.stdout.String(), "smoke-container-collector enroll --url URL") {
		t.Errorf("help lacks enroll: %s", h.stdout.String())
	}
}
