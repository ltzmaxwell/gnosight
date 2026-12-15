package store

import (
	"crypto/ed25519"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed aion_certs/*.gnosight.json aion_certs/*.ao aion_certs/aion_signer.pub
var embeddedAionCerts embed.FS

// AionCertVerifyReport summarizes GnoSight's independent server-side cryptographic
// and Radical Honesty verification of an `aion/cert/v1` certificate.
type AionCertVerifyReport struct {
	Schema            string   `json:"schema"`
	PkgPath           string   `json:"pkg_path"`
	OriginalVerdict   string   `json:"original_verdict"`
	EffectiveVerdict  string   `json:"effective_verdict"`
	Downgraded        bool     `json:"downgraded"`
	SignaturePresent  bool     `json:"signature_present"`
	SignatureVerified bool     `json:"signature_verified"`
	Reasons           []string `json:"reasons"`
}

// VerifyAionCert independently verifies an `aion/cert/v1` certificate in-place:
//  1. Never trusts an incoming `attestation.verified: true` boolean — re-runs
//     `crypto/ed25519.Verify` over `attestation.signed_payload` and checks that
//     `file_hash` and `cert_hash` inside the signed payload match the certificate.
//  2. Enforces GnoSight's Radical Honesty rules: excerpts, uncovered/assumed/refused
//     obligations, or invalid Ed25519 signatures can never keep verdict `PROVED`.
func VerifyAionCert(cert *GnoproveCert) AionCertVerifyReport {
	rep := AionCertVerifyReport{
		Reasons: []string{},
	}
	if cert == nil {
		rep.Reasons = append(rep.Reasons, "nil certificate")
		return rep
	}
	rep.Schema = cert.Schema
	rep.PkgPath = cert.Package.Path
	rep.OriginalVerdict = strings.ToUpper(strings.TrimSpace(cert.Result.Verdict))
	if rep.OriginalVerdict == "" {
		rep.OriginalVerdict = "UNPROVED"
	}
	rep.EffectiveVerdict = rep.OriginalVerdict

	// 1. Independent cryptographic Ed25519 verification.
	sigFailed := false
	if cert.Attestation != nil {
		att := cert.Attestation
		att.Verified = false // never trust incoming JSON claim
		if att.SignerPubKey != "" || att.Signature != "" || att.SignedPayload != "" {
			rep.SignaturePresent = true
			if err := verifyEd25519Attestation(cert, att); err != nil {
				sigFailed = true
				rep.Reasons = append(rep.Reasons, err.Error())
			} else {
				att.Verified = true
				rep.SignatureVerified = true
			}
		}
	}

	// 2. Radical Honesty verdict enforcement.
	if sigFailed {
		rep.EffectiveVerdict = "REFUSED"
		rep.Downgraded = rep.EffectiveVerdict != rep.OriginalVerdict
		cert.Result.Verdict = rep.EffectiveVerdict
		return rep
	}
	if cert.Revoked != nil {
		rep.EffectiveVerdict = "REVOKED"
		rep.Downgraded = rep.EffectiveVerdict != rep.OriginalVerdict
		cert.Result.Verdict = rep.EffectiveVerdict
		return rep
	}
	if rep.OriginalVerdict == "PROVED" {
		if len(cert.Result.Refused) > 0 {
			rep.EffectiveVerdict = "REFUSED"
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("%d refused obligations present", len(cert.Result.Refused)))
		} else {
			if strings.ToLower(strings.TrimSpace(cert.Package.Scope)) != "package" {
				rep.EffectiveVerdict = "PARTIAL"
				rep.Reasons = append(rep.Reasons, fmt.Sprintf("scope=%q auto-downgraded from PROVED to PARTIAL", cert.Package.Scope))
			}
			if len(cert.Result.NotCovered) > 0 {
				rep.EffectiveVerdict = "PARTIAL"
				rep.Reasons = append(rep.Reasons, fmt.Sprintf("%d notCovered items present", len(cert.Result.NotCovered)))
			}
			if len(cert.Result.Assumed) > 0 {
				rep.EffectiveVerdict = "PARTIAL"
				rep.Reasons = append(rep.Reasons, fmt.Sprintf("%d assumed FFI/external items present", len(cert.Result.Assumed)))
			}
			if len(cert.Result.Proved) == 0 {
				rep.EffectiveVerdict = "PARTIAL"
				rep.Reasons = append(rep.Reasons, "0 proved obligations")
			}
		}
	}
	rep.Downgraded = rep.EffectiveVerdict != rep.OriginalVerdict
	cert.Result.Verdict = rep.EffectiveVerdict
	return rep
}

func verifyEd25519Attestation(cert *GnoproveCert, att *CertAttestation) error {
	if att.SignerPubKey == "" || att.Signature == "" || att.SignedPayload == "" {
		return fmt.Errorf("incomplete Ed25519 attestation (requires signer_pubkey, signature, and signed_payload)")
	}
	pub, err := hex.DecodeString(strings.TrimSpace(att.SignerPubKey))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("malformed Ed25519 signer_pubkey")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(att.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("malformed Ed25519 signature")
	}
	const prefix = "aion-cert-v1:"
	if !strings.HasPrefix(att.SignedPayload, prefix) {
		return fmt.Errorf("signed_payload missing canonical %q prefix", prefix)
	}
	var payload struct {
		FileHash string `json:"file_hash"`
		Status   string `json:"status"`
		CertHash string `json:"cert_hash"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(att.SignedPayload, prefix)), &payload); err != nil {
		return fmt.Errorf("invalid signed_payload JSON: %w", err)
	}
	if cert.Package.SrcHash != "" && payload.FileHash != cert.Package.SrcHash {
		return fmt.Errorf("signed_payload file_hash %q does not match package.srcHash %q", payload.FileHash, cert.Package.SrcHash)
	}
	if att.CertHash != "" && payload.CertHash != att.CertHash {
		return fmt.Errorf("signed_payload cert_hash %q does not match attestation.cert_hash %q", payload.CertHash, att.CertHash)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(att.SignedPayload), sig) {
		return fmt.Errorf("Ed25519 signature verification failed")
	}
	return nil
}

type embeddedAionPkg struct {
	CertFile   string
	SourceFile string
	SourceName string
	Category   string
	Desc       string
	CertID     string
	RecheckCmd string
}

func (s *Store) seedAionCerts() {
	specs := []embeddedAionPkg{
		{
			CertFile:   "aion_certs/clearing.gnosight.json",
			SourceFile: "aion_certs/clearing.ao",
			SourceName: "clearing.ao",
			Category:   "Aion / Clearing",
			Desc:       "Aion Showcase A financial clearing core — 3-party fee/settlement conservation verified by dual-backend Silicon + Carbon with Ed25519 attestation.",
			CertID:     "aion-cert-001",
			RecheckCmd: "aionc check --strict-caps --viper --viper-backend both case-studies/clearing-engine/v2_proven_core/clearing",
		},
		{
			CertFile:   "aion_certs/custody_ledger.gnosight.json",
			SourceFile: "aion_certs/custody_ledger.ao",
			SourceName: "ledger.ao",
			Category:   "Aion / Custody",
			Desc:       "Multi-tenant custody ledger with ghost/lemma inductive global supply conservation (`seq_sum`) verified by Silicon + Carbon.",
			CertID:     "aion-cert-002",
			RecheckCmd: "aionc check --strict-caps --viper --viper-backend both case-studies/custody-vault/v2_proven_core/ledger",
		},
		{
			CertFile:   "aion_certs/custody_audit.gnosight.json",
			SourceFile: "aion_certs/custody_audit.ao",
			SourceName: "audit.ao",
			Category:   "Aion / Custody",
			Desc:       "Append-only custody audit chain with recursive `Ref[AuditEntry]` separation-logic predicates verified by Silicon + Carbon.",
			CertID:     "aion-cert-003",
			RecheckCmd: "aionc check --strict-caps --viper --viper-backend both case-studies/custody-vault/v2_proven_core/audit",
		},
		{
			CertFile:   "aion_certs/custody_policy.gnosight.json",
			SourceFile: "aion_certs/custody_policy.ao",
			SourceName: "policy.ao",
			Category:   "Aion / Custody",
			Desc:       "Behavioral-subtyping `TransferPolicy` (Liskov refinement) and contracted fee closures verified by Silicon + Carbon + zero-sorry Lean 4.",
			CertID:     "aion-cert-004",
			RecheckCmd: "aionc check --strict-caps --viper --viper-backend both case-studies/custody-vault/v2_proven_core/policy",
		},
		{
			CertFile:   "aion_certs/custody_vault.gnosight.json",
			SourceFile: "aion_certs/custody_vault.ao",
			SourceName: "vault.ao",
			Category:   "Aion / Custody",
			Desc:       "Custody vault with `Mutex[VaultReserve]` lock invariants, `Chan[i64]` order-queue protocol invariants, and `@secret` non-interference.",
			CertID:     "aion-cert-005",
			RecheckCmd: "aionc check --strict-caps --viper --viper-backend both case-studies/custody-vault/v2_proven_core/vault",
		},
	}

	for _, sp := range specs {
		rawCert, err := embeddedAionCerts.ReadFile(sp.CertFile)
		if err != nil {
			continue
		}
		var c GnoproveCert
		if err := json.Unmarshal(rawCert, &c); err != nil || c.Schema != "aion/cert/v1" {
			continue
		}
		VerifyAionCert(&c)
		rawSrc, _ := embeddedAionCerts.ReadFile(sp.SourceFile)
		src := string(rawSrc)
		if src == "" {
			src = fmt.Sprintf("// Exported from Aion (%s)\npackage %s\n", c.Package.Path, filepath.Base(c.Package.Path))
		}
		s.addPackage(c.Package.Path, sp.Category, sp.Desc, sp.SourceName, src, &c, sp.CertID, sp.RecheckCmd)
	}
}

// LoadAionCertDir ingests all `*.json` `aion/cert/v1` certificate bundles from `dir`,
// running independent Ed25519 + Radical Honesty verification on every bundle.
func (s *Store) LoadAionCertDir(dir string) (int, error) {
	if strings.TrimSpace(dir) == "" {
		return 0, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	loaded := 0
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		fullPath := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		var c GnoproveCert
		if err := json.Unmarshal(raw, &c); err != nil || c.Schema != "aion/cert/v1" || c.Package.Path == "" {
			continue
		}
		VerifyAionCert(&c)

		// Look for sibling `.ao` file with matching base stem if available.
		stem := strings.TrimSuffix(strings.TrimSuffix(e.Name(), ".gnosight.json"), ".json")
		srcName := stem + ".ao"
		srcCode := ""
		if b, rerr := os.ReadFile(filepath.Join(dir, srcName)); rerr == nil && len(b) > 0 {
			srcCode = string(b)
		} else if existing, ok := s.packages[c.Package.Path]; ok {
			srcName = existing.SourceFile
			srcCode = existing.SourceCode
		} else {
			srcCode = fmt.Sprintf("// Verified Aion package %s\n// Source hash: %s\n", c.Package.Path, c.Package.SrcHash)
		}

		recheck := fmt.Sprintf("aionc cert export-gnosight --pkg-path %s <cert.json>", c.Package.Path)
		if existing, ok := s.packages[c.Package.Path]; ok && existing.RecheckCmd != "" {
			recheck = existing.RecheckCmd
		}
		certID := fmt.Sprintf("aion-live-%03d", loaded+1)
		if existing, ok := s.packages[c.Package.Path]; ok && existing.Summary.CertID != "" {
			certID = existing.Summary.CertID
		}
		s.upsertPackageLocked(c.Package.Path, "Aion / Verified", c.Result.Summary, srcName, srcCode, &c, certID, recheck)
		loaded++
	}
	return loaded, nil
}
