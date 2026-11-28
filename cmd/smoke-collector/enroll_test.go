package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aircraft-it/smoke-collector/internal/enroll"
)

const pendingBody = `{"error":{"code":"ENROLLMENT_PENDING","message":"This host is waiting for approval"}}`

// A host enrolled pending approval: the OS report is refused with ENROLLMENT_PENDING. That is
// not a failure (exit 0, one line), and the lockfile report is not tried (it would be refused too).
func TestEnrollmentPending(t *testing.T) {
	for _, scan := range []string{"os", "os,lockfiles", "lockfiles"} {
		t.Run(scan, func(t *testing.T) {
			smoke := newFakeSmoke(t)
			smoke.reply("/api/v1/collector/report", 403, pendingBody)
			smoke.reply("/api/v1/collector/lockfiles", 403, pendingBody)
			app, _ := lockfileTree(t)
			body := "url=" + smoke.url + "\ntoken=" + secret + "\nscan=" + scan + "\n"
			if strings.Contains(scan, "lockfiles") {
				body += "lockfile=" + app + "\n"
			}
			cfg := writeConfig(t, body)
			h := newHarness(t, nil, nil)
			if code := h.app.main(context.Background(), []string{"run", "--insecure-http", "--config", cfg}); code != exitOK {
				t.Fatalf("code = %d, want 0: %s", code, h.stderr.String())
			}
			want := map[string]string{"os": "/api/v1/collector/report", "os,lockfiles": "/api/v1/collector/report",
				"lockfiles": "/api/v1/collector/lockfiles"}[scan]
			if smoke.paths() != want {
				t.Errorf("requests = %s, want %s", smoke.paths(), want)
			}
			out := h.stdout.String()
			if strings.Count(out, "waiting for approval in Smoke") != 1 || strings.Count(out, "\n") != 1 {
				t.Errorf("want one line about approval, stdout:\n%s", out)
			}
			if h.stderr.Len() != 0 {
				t.Errorf("stderr: %s", h.stderr.String())
			}
			h.noSecret(t)
		})
	}
}

// Another 403 is still a rejection.
func TestOther403IsRejected(t *testing.T) {
	smoke := newFakeSmoke(t)
	smoke.reply("/api/v1/collector/report", 403, `{"error":{"code":"FORBIDDEN"}}`)
	cfg := writeConfig(t, "url="+smoke.url+"\ntoken="+secret+"\n")
	h := newHarness(t, nil, nil)
	if code := h.app.main(context.Background(), []string{"run", "--insecure-http", "--config", cfg}); code != exitRejected {
		t.Fatalf("code = %d, want %d", code, exitRejected)
	}
}

func TestEnrollCommand(t *testing.T) {
	var gotUA string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.UserAgent()
		if r.URL.Path != enroll.Path || r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"status":"enrolled","reinstall":false,"assetId":null,"assetName":"web-01","tokens":{"collector":"smk_issued_collector_token_1234"}}`))
	}))
	defer ts.Close()
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enroll")
	if err := os.WriteFile(tokenFile, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, nil, nil)
	h.app.newEnroll = func() *enroll.Command {
		return &enroll.Command{Program: "smoke-collector", Version: "0.6.0", UserAgent: "smoke-collector/0.6.0 (linux/amd64)",
			Stdout: &h.stdout, Stderr: &h.stderr, HTTP: ts.Client(), Root: dir,
			Hostname: func() (string, error) { return "web-01", nil }}
	}
	out := filepath.Join(dir, "result")
	code := h.app.main(context.Background(), []string{"enroll", "--url", ts.URL, "--insecure-http", "--token-file", tokenFile,
		"--programs", "collector", "--output", out})
	if code != exitOK {
		t.Fatalf("code %d: %s", code, h.stderr.String())
	}
	data, _ := os.ReadFile(out)
	if !strings.Contains(string(data), "collector_token=smk_issued_collector_token_1234\n") || gotUA != "smoke-collector/0.6.0 (linux/amd64)" {
		t.Errorf("output %q, User-Agent %q", data, gotUA)
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), "smk_issued") {
		t.Errorf("token printed")
	}
	h.noSecret(t)

	h.stdout.Reset()
	if code := h.app.main(context.Background(), []string{"help"}); code != exitOK || !strings.Contains(h.stdout.String(), "smoke-collector enroll --url URL") {
		t.Errorf("help lacks enroll: %s", h.stdout.String())
	}
}
