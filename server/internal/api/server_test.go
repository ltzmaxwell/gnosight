package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ltzmaxwell/gnosight/server/internal/analyzer"
	"github.com/ltzmaxwell/gnosight/server/internal/store"
)

func TestGnoSightAPIEndToEnd(t *testing.T) {
	st := store.New("gnoland-1", "", "")
	srv := NewServer(st, "")

	// 1. Health + Packages
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/packages", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("packages %d", rec.Code)
	}

	// 2. Inspect wugnot REVOKED cert + caught golden cert
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/packages/inspect?path=gno.land/r/gnoland/wugnot", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("REVOKED")) {
		t.Fatalf("expected wugnot REVOKED detail, got %d", rec.Code)
	}

	// 3. Live Paste-and-X-Ray static security scan
	payload, _ := json.Marshal(map[string]string{
		"file_name": "leak.gno",
		"source":    "package leak\nimport \"chain/banker\"\nvar bk banker.Banker\nfunc Grab(cur realm) { bk = banker.NewBanker(banker.BankerTypeRealmSend, cur) }",
	})
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/api/analyze", bytes.NewReader(payload)))
	if rec.Code != http.StatusOK {
		t.Fatalf("analyze failed: %d %s", rec.Code, rec.Body.String())
	}
	var rep analyzer.XRayReport
	_ = json.Unmarshal(rec.Body.Bytes(), &rep)
	if len(rep.Findings) == 0 {
		t.Fatalf("expected banker persistence finding, got none")
	}

	// 4. Demo Commit Report on bnt-000001
	commitBody := []byte(`{"reporter":"g1wh000000000000000000000000000000000001","severity":"CRITICAL","commit_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/api/demo/bounties/bnt-000001/commit", bytes.NewReader(commitBody)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("commit failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Aion blueprints
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/aion-examples", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("emit-gno")) {
		t.Fatalf("aion-examples failed: %d", rec.Code)
	}

	// 6. Demo Create Bounty
	createBody := []byte(`{"pkg_path":"gno.land/r/ltzmaxwell/demo","title":"Test Escrow","target_invariants":"Total supply preserved","sponsor":"g1xnv893735y5ef0we0e8w3empa55lnvkfcmn3qs","amount":50000000,"days":30}`)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/api/demo/bounties", bytes.NewReader(createBody)))
	if rec.Code != http.StatusCreated || !bytes.Contains(rec.Body.Bytes(), []byte("Test Escrow")) {
		t.Fatalf("create bounty failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Inspect real embedded Aion Ed25519-signed dual-backend certificate & verify via POST /api/certs/verify-aion
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/packages/inspect?path=gno.land/r/ltzmaxwell/clearing", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"attestation_verified":true`)) {
		t.Fatalf("expected clearing Aion package with attestation_verified=true, got %d %s", rec.Code, rec.Body.String())
	}
	var clearingDetail store.PackageDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &clearingDetail); err != nil || clearingDetail.Cert == nil {
		t.Fatalf("unmarshal clearing detail: %v", err)
	}
	certRaw, _ := json.Marshal(clearingDetail.Cert)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/api/certs/verify-aion", bytes.NewReader(certRaw)))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"signature_verified":true`)) || !bytes.Contains(rec.Body.Bytes(), []byte(`"effective_verdict":"PROVED"`)) {
		t.Fatalf("verify-aion valid cert failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestStaticSPAServing(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html><title>GnoSight</title>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bundle.js"), []byte("console.log('ok')"), 0o644); err != nil {
		t.Fatal(err)
	}

	st := store.New("gnoland-1", "", "")
	srv := NewServer(st, dir)

	for _, route := range []string{"/", "/pkg?path=gno.land/r/gnoland/wugnot", "/bounties", "/xray", "/aion-bridge"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest("GET", route, nil))
		if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("<title>GnoSight</title>")) {
			t.Fatalf("route %s failed: %d %s", route, rec.Code, rec.Body.String())
		}
	}

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/bundle.js", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("console.log")) {
		t.Fatalf("static asset failed: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/does-not-exist", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown api path, got %d", rec.Code)
	}
}
