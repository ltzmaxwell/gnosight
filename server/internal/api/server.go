package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/ltzmaxwell/gnosight/server/internal/analyzer"
	"github.com/ltzmaxwell/gnosight/server/internal/store"
)

type Server struct {
	store     *store.Store
	staticDir string
	mux       *http.ServeMux
}

func NewServer(st *store.Store, staticDir string) *Server {
	s := &Server{
		store:     st,
		staticDir: staticDir,
		mux:       http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/packages", s.handleListPackages)
	s.mux.HandleFunc("GET /api/packages/inspect", s.handleInspectPackage)
	s.mux.HandleFunc("POST /api/analyze", s.handleAnalyzeSource)
	s.mux.HandleFunc("GET /api/bounties", s.handleListBounties)
	s.mux.HandleFunc("POST /api/demo/bounties", s.handleDemoCreateBounty)
	s.mux.HandleFunc("POST /api/demo/bounties/{id}/commit", s.handleDemoCommitReport)
	s.mux.HandleFunc("GET /api/aion-examples", s.handleAionExamples)
	s.mux.HandleFunc("POST /api/certs/verify-aion", s.handleVerifyAionCert)

	if s.staticDir != "" {
		fs := http.FileServer(http.Dir(s.staticDir))
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeErr(w, http.StatusNotFound, "not found")
				return
			}
			clean := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
			target := filepath.Join(s.staticDir, clean)
			if st, err := os.Stat(target); err == nil && !st.IsDir() {
				fs.ServeHTTP(w, r)
				return
			}
			http.ServeFile(w, r, filepath.Join(s.staticDir, "index.html"))
		})
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Health())
}

func (s *Server) handleListPackages(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	list := s.store.ListPackages(q.Get("q"), q.Get("verdict"), q.Get("scope"))
	writeJSON(w, http.StatusOK, map[string]any{"packages": list, "count": len(list)})
}

func (s *Server) handleInspectPackage(w http.ResponseWriter, r *http.Request) {
	pkgPath := r.URL.Query().Get("path")
	pd, ok := s.store.GetPackage(pkgPath)
	if !ok {
		writeErr(w, http.StatusNotFound, "package not indexed")
		return
	}
	writeJSON(w, http.StatusOK, pd)
}

func (s *Server) handleAnalyzeSource(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
	var req struct {
		FileName string `json:"file_name"`
		Source   string `json:"source"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if strings.TrimSpace(req.Source) == "" {
		writeErr(w, http.StatusBadRequest, "source is required")
		return
	}
	if req.FileName == "" {
		req.FileName = "contract.gno"
	}
	rep := analyzer.Analyze(req.FileName, req.Source)
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleListBounties(w http.ResponseWriter, r *http.Request) {
	list := s.store.ListBounties()
	writeJSON(w, http.StatusOK, map[string]any{"bounties": list, "count": len(list)})
}

func (s *Server) handleDemoCreateBounty(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PkgPath          string `json:"pkg_path"`
		Title            string `json:"title"`
		TargetInvariants string `json:"target_invariants"`
		Sponsor          string `json:"sponsor"`
		Amount           int64  `json:"amount"`
		Days             int    `json:"days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if !strings.HasPrefix(req.PkgPath, "gno.land/") || strings.TrimSpace(req.Title) == "" {
		writeErr(w, http.StatusBadRequest, "pkg_path (gno.land/...) and title are required")
		return
	}
	b := s.store.CreateDemoBounty(req.PkgPath, req.Title, req.TargetInvariants, req.Sponsor, req.Amount, req.Days)
	writeJSON(w, http.StatusCreated, map[string]any{"bounty": b})
}

func (s *Server) handleDemoCommitReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Reporter   string `json:"reporter"`
		Severity   string `json:"severity"`
		CommitHash string `json:"commit_hash"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	rep, err := s.store.CommitDemoReport(id, req.Reporter, req.Severity, req.CommitHash)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"report": rep})
}

func (s *Server) handleAionExamples(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"blueprints": s.store.Blueprints()})
}

func (s *Server) handleVerifyAionCert(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 512*1024)
	var cert store.GnoproveCert
	if err := json.NewDecoder(r.Body).Decode(&cert); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid aion/cert/v1 JSON")
		return
	}
	if cert.Schema != "aion/cert/v1" {
		writeErr(w, http.StatusBadRequest, "unsupported schema (expected aion/cert/v1)")
		return
	}
	rep := store.VerifyAionCert(&cert)
	writeJSON(w, http.StatusOK, map[string]any{
		"report": rep,
		"cert":   cert,
	})
}
