package registry

import (
	"strings"

	"gno.land/p/nt/avl/pager/v0"
	"gno.land/p/nt/avl/rotree/v0"
	"gno.land/p/nt/ufmt/v0"
)

// Render renders human-readable gnoweb views for all registered certificates.
func Render(path string) string {
	path = strings.TrimSpace(path)
	if path == "" || strings.HasPrefix(path, "?") {
		return renderIndex(path)
	}
	if strings.HasPrefix(path, "cert/") {
		return renderCert(strings.TrimPrefix(path, "cert/"))
	}
	if certs.Has(path) {
		return renderCert(path)
	}
	if v := byPkg.Get(path); v != nil {
		return renderCert(v.(*Certificate).ID)
	}
	return "# 404 — Certificate Not Found\n\nReturn to [GnoSight Proof Registry](/r/ltzmaxwell/gnosight/registry)."
}

func renderIndex(rawPath string) string {
	var b strings.Builder
	b.WriteString("# GnoSight Proof & Audit Registry (`/r/ltzmaxwell/gnosight/registry`)\n\n")
	b.WriteString("On-chain attestation ledger for `gnoprove/cert/v2` and `aionc` verification certificates. Every certificate records both the claim and its exact price (scope, premises, refusals, vacuity, and revocations).\n\n")
	b.WriteString(ufmt.Sprintf("- **Total Certificates:** %d\n", certs.Size()))
	b.WriteString(ufmt.Sprintf("- **Indexed Packages:** %d\n", byPkg.Size()))
	b.WriteString(ufmt.Sprintf("- **Curated Attesters:** %d\n\n", trustedAttesters.Size()))

	if certs.Size() == 0 {
		b.WriteString("_No certificates registered yet._\n")
		return b.String()
	}

	ro := rotree.Wrap(certs, nil)
	p := pager.NewPager(ro, 20, true)
	page := p.MustGetPageByPath(rawPath)

	b.WriteString("| Cert | Package | Verdict | Scope | Proved / Refused | Premises (Unchecked / Tested) | Prover |\n")
	b.WriteString("| :--- | :--- | :--- | :--- | :---: | :---: | :--- |\n")
	for _, item := range page.Items {
		c := item.Value.(*Certificate)
		b.WriteString(ufmt.Sprintf("| [%s](/r/ltzmaxwell/gnosight/registry:cert/%s) | `%s` | **%s** | `%s` | %d / %d | %d / %d | `%s` |\n",
			c.ID, c.ID, c.PkgPath, c.Verdict, c.Scope,
			c.ProvedCount, c.RefusedCount, c.PremisesCount, c.PremisesTestedCount, c.ProverName))
	}
	if picker := page.Picker(rawPath); picker != "" {
		b.WriteString("\n" + picker + "\n")
	}
	return b.String()
}

func renderCert(id string) string {
	v := certs.Get(id)
	if v == nil {
		return "# Certificate Not Found: `" + id + "`\n"
	}
	c := v.(*Certificate)
	var b strings.Builder
	b.WriteString(ufmt.Sprintf("# Certificate `%s` — **%s** (`%s`)\n\n", c.ID, c.Verdict, c.Scope))
	if c.Revoked {
		b.WriteString(ufmt.Sprintf("> [!WARNING]\n> **REVOKED** by `%s` at `%d`: %s\n\n", c.RevokedBy, c.RevokedAt, c.RevokedReason))
	}
	b.WriteString(ufmt.Sprintf("- **Package:** `%s`\n", c.PkgPath))
	b.WriteString(ufmt.Sprintf("- **Source Hash:** `%s`\n", c.SrcHash))
	b.WriteString(ufmt.Sprintf("- **Schema:** `%s` | **Prover:** `%s %s` | **GnoVM Commit:** `%s`\n", c.Schema, c.ProverName, c.ProverVersion, c.GnoVMCommit))
	b.WriteString(ufmt.Sprintf("- **Backends:** `%s` | **Vacuity:** `%s`\n", c.Backends, c.VacuityStatus))
	b.WriteString(ufmt.Sprintf("- **Counts:** Proved=%d · Assumed=%d · Unchecked Premises=%d · Tested Premises=%d · Refused=%d\n",
		c.ProvedCount, c.AssumedCount, c.PremisesCount, c.PremisesTestedCount, c.RefusedCount))
	b.WriteString(ufmt.Sprintf("- **Attester:** `%s` (curated=%t)\n", c.Attester, trustedAttesters.Has(c.Attester.String())))
	b.WriteString(ufmt.Sprintf("- **Artifact Hash:** `%s`\n", c.CertHash))
	if c.CertURL != "" {
		b.WriteString(ufmt.Sprintf("- **Full Certificate JSON:** %s\n", c.CertURL))
	}
	b.WriteString("\n## Honest Summary\n\n" + c.Summary + "\n\n")
	b.WriteString("[Back to Registry](/r/ltzmaxwell/gnosight/registry) · [Security Bounties](/r/ltzmaxwell/gnosight/bounties)\n")
	return b.String()
}
