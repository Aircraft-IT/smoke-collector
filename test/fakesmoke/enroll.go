package main

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
)

// Fake enrollment API (spec FR-COL-18 to 20) for install tests: POST /api/v1/collector/enroll with
// the enrollment token answers with the tokens the report endpoints accept. While pendingFile
// exists, enrollments are "pending" and the report endpoints answer 403 ENROLLMENT_PENDING
// (remove the file to "approve" the host). An enrollment of the same hostname and machine-id hash
// again is a reinstall. The last request body is written to save (it holds no token).

var hashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func registerEnroll(mux *http.ServeMux, enrollToken, osToken, ctToken, pendingFile, save string) {
	seen := map[string]bool{}
	mux.HandleFunc("POST /api/v1/collector/enroll", func(w http.ResponseWriter, r *http.Request) {
		reply := func(status int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(v)
		}
		apiErr := func(status int, code string) {
			log.Printf("enrollment refused: %d %s", status, code)
			reply(status, map[string]any{"error": map[string]string{"code": code, "message": "refused"}})
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if enrollToken == "" || subtle.ConstantTimeCompare([]byte(got), []byte(enrollToken)) != 1 {
			apiErr(401, "UNAUTHENTICATED")
			return
		}
		data, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		var req struct {
			Hostname      string   `json:"hostname"`
			MachineIDHash *string  `json:"machineIdHash"`
			Name          *string  `json:"name"`
			Programs      []string `json:"programs"`
		}
		if r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(data, &req) != nil ||
			req.Hostname == "" || len(req.Hostname) > 253 || len(req.Programs) == 0 ||
			(req.MachineIDHash != nil && !hashRe.MatchString(*req.MachineIDHash)) ||
			(req.Name != nil && (len(*req.Name) < 1 || len(*req.Name) > 100)) {
			apiErr(400, "VALIDATION_FAILED")
			return
		}
		tokens := map[string]string{}
		for _, p := range req.Programs {
			switch p {
			case "collector":
				tokens[p] = osToken
			case "containers":
				tokens[p] = ctToken
			default:
				apiErr(400, "VALIDATION_FAILED")
				return
			}
		}
		if save != "" {
			_ = os.WriteFile(save, data, 0o600)
		}
		hash := ""
		if req.MachineIDHash != nil {
			hash = *req.MachineIDHash
		}
		key := req.Hostname + " " + hash
		reinstall := seen[key]
		seen[key] = true
		status := "enrolled"
		if _, err := os.Stat(pendingFile); pendingFile != "" && err == nil {
			status = "pending"
		}
		name := req.Hostname
		if req.Name != nil {
			name = *req.Name
		}
		var assetID any = "4d3c2b1a-0000-4000-8000-000000000001"
		if status == "pending" {
			assetID = nil
		}
		//nolint:gosec // values are %q-quoted; test server only
		log.Printf("enrollment %s: hostname=%q hash=%v name=%q programs=%q reinstall=%v ua=%q", status, req.Hostname,
			hash != "", name, strings.Join(req.Programs, ","), reinstall, r.UserAgent())
		code := 201
		if reinstall {
			code = 200
		}
		reply(code, map[string]any{"status": status, "reinstall": reinstall, "assetId": assetID, "assetName": name, "tokens": tokens})
	})
}

// pendingGate answers the report endpoints with 403 ENROLLMENT_PENDING while pendingFile exists.
func pendingGate(pendingFile string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if pendingFile != "" && r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/collector/") &&
			r.URL.Path != "/api/v1/collector/enroll" {
			if _, err := os.Stat(pendingFile); err == nil {
				log.Printf("report refused: 403 ENROLLMENT_PENDING (%s)", r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(403)
				_, _ = io.WriteString(w, `{"error":{"code":"ENROLLMENT_PENDING","message":"This host is waiting for approval"}}`)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
