package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedAionCertsEd25519VerifiedAndProved(t *testing.T) {
	st := New("gnoland-1", "", "")
	expected := []string{
		"gno.land/r/ltzmaxwell/clearing",
		"gno.land/r/ltzmaxwell/custody/ledger",
		"gno.land/r/ltzmaxwell/custody/audit",
		"gno.land/r/ltzmaxwell/custody/policy",
		"gno.land/r/ltzmaxwell/custody/vault",
	}

	for _, pkg := range expected {
		pd, ok := st.GetPackage(pkg)
		if !ok {
			t.Fatalf("expected embedded Aion package %s to be indexed", pkg)
		}
		if pd.Summary.Verdict != "PROVED" {
			t.Fatalf("%s: expected verdict PROVED, got %s", pkg, pd.Summary.Verdict)
		}
		if pd.Summary.CertSchema != "aion/cert/v1" {
			t.Fatalf("%s: expected schema aion/cert/v1, got %s", pkg, pd.Summary.CertSchema)
		}
		if !pd.Summary.AttestationVerified || pd.Cert == nil || pd.Cert.Attestation == nil || !pd.Cert.Attestation.Verified {
			t.Fatalf("%s: expected independent Ed25519 attestation verified=true", pkg)
		}
		if pd.Cert.Backends["viper-silicon"].Image == "" || pd.Cert.Backends["viper-carbon"].Image == "" {
			t.Fatalf("%s: expected dual viper-silicon + viper-carbon backends, got %+v", pkg, pd.Cert.Backends)
		}
		if pd.Cert.Result.Vacuity.Contracts != "PASS" || pd.Cert.Result.Vacuity.Bodies != "PASS" {
			t.Fatalf("%s: expected PASS/PASS vacuity, got %+v", pkg, pd.Cert.Result.Vacuity)
		}
		if len(pd.Cert.Result.Proved) == 0 || len(pd.Cert.Result.NotCovered) != 0 {
			t.Fatalf("%s: unexpected proved/notCovered counts: %d/%d", pkg, len(pd.Cert.Result.Proved), len(pd.Cert.Result.NotCovered))
		}
	}
}

func TestVerifyAionCertRejectsTamperedSignatureAndDowngradesHonesty(t *testing.T) {
	raw, err := embeddedAionCerts.ReadFile("aion_certs/custody_vault.gnosight.json")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Tampered signature with forged `verified: true` MUST fail Ed25519 and become REFUSED.
	var forged GnoproveCert
	if err := json.Unmarshal(raw, &forged); err != nil {
		t.Fatal(err)
	}
	forged.Attestation.Verified = true
	// Flip first byte of signature hex
	if strings.HasPrefix(forged.Attestation.Signature, "00") {
		forged.Attestation.Signature = "ff" + forged.Attestation.Signature[2:]
	} else {
		forged.Attestation.Signature = "00" + forged.Attestation.Signature[2:]
	}
	rep := VerifyAionCert(&forged)
	if rep.SignatureVerified || forged.Attestation.Verified || rep.EffectiveVerdict != "REFUSED" || !rep.Downgraded {
		t.Fatalf("expected forged Ed25519 signature rejected & REFUSED, got %+v", rep)
	}

	// 2. Swapped srcHash MUST fail signed_payload binding check.
	var swapped GnoproveCert
	if err := json.Unmarshal(raw, &swapped); err != nil {
		t.Fatal(err)
	}
	swapped.Package.SrcHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	repSwap := VerifyAionCert(&swapped)
	if repSwap.SignatureVerified || repSwap.EffectiveVerdict != "REFUSED" {
		t.Fatalf("expected srcHash mismatch rejected & REFUSED, got %+v", repSwap)
	}

	// 3. Radical Honesty: scope=excerpt claiming PROVED MUST be server-side downgraded to PARTIAL.
	var excerpt GnoproveCert
	if err := json.Unmarshal(raw, &excerpt); err != nil {
		t.Fatal(err)
	}
	excerpt.Package.Scope = "excerpt"
	repEx := VerifyAionCert(&excerpt)
	if !repEx.SignatureVerified || repEx.EffectiveVerdict != "PARTIAL" || !repEx.Downgraded {
		t.Fatalf("expected excerpt downgraded to PARTIAL (while sig still valid), got %+v", repEx)
	}
}

func TestLoadAionCertDirDynamicIngestion(t *testing.T) {
	raw, err := embeddedAionCerts.ReadFile("aion_certs/custody_policy.gnosight.json")
	if err != nil {
		t.Fatal(err)
	}
	var c GnoproveCert
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	c.Package.Path = "gno.land/r/ltzmaxwell/custom/livepkg"
	out, _ := json.MarshalIndent(c, "", "  ")

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "livepkg.gnosight.json"), out, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "livepkg.ao"), []byte("package livepkg\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	st := New("gnoland-1", "", "")
	n, err := st.LoadAionCertDir(dir)
	if err != nil || n != 1 {
		t.Fatalf("LoadAionCertDir: n=%d err=%v", n, err)
	}
	pd, ok := st.GetPackage("gno.land/r/ltzmaxwell/custom/livepkg")
	if !ok || pd.Summary.Verdict != "PROVED" || !pd.Summary.AttestationVerified {
		t.Fatalf("expected loaded livepkg PROVED + Ed25519 verified, got ok=%v pd=%+v", ok, pd)
	}
}
