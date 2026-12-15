package registry

import (
	"strings"

	"gno.land/p/nt/avl/pager/v0"
	"gno.land/p/nt/avl/rotree/v0"
	"gno.land/p/nt/markdown/sanitize/v0"
	"gno.land/p/nt/ufmt/v0"
)

// Render renders human-readable gnoweb views for all registered certificates.
func Render(path string) string {
	path = strings.TrimSpace(path)
	if path == "" || strings.HasPrefix(path, "?") {
		return renderIndex(path)
	}
	if path == "trusted" {
		return renderTrustedPaths()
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
	return "# 404 — Certificate Not Found: " + sanitize.InlineCode(path) + "\n\nReturn to [GnoSight Proof Registry](/r/ltzmaxwell/gnosight/registry)."
}

func renderIndex(rawPath string) string {
	var b strings.Builder
	b.WriteString("# GnoSight Proof & Audit Registry (`/r/ltzmaxwell/gnosight/registry`)\n\n")
	b.WriteString("On-chain attestation ledger for `gnoprove/cert/v2` and `aionc` verification certificates. Every certificate records both the claim and its exact price (scope, premises, refusals, vacuity, and revocations).\n\n")
	b.WriteString(ufmt.Sprintf("- **Total Certificates:** %d\n", certs.Size()))
	b.WriteString(ufmt.Sprintf("- **Indexed Packages:** %d (`%d` curated)\n", byPkg.Size(), byPkgTrusted.Size()))
	b.WriteString(ufmt.Sprintf("- **Curated Attesters:** %d\n", trustedAttesters.Size()))
	b.WriteString("- **gnoweb Interchange:** [View cleared `-trusted-paths` list](/r/ltzmaxwell/gnosight/registry:trusted) · [Register Certificate (`$help`)](/r/ltzmaxwell/gnosight/registry$help&func=RegisterCertificate)\n\n")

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
		b.WriteString(ufmt.Sprintf("| [%s](/r/ltzmaxwell/gnosight/registry:cert/%s) | %s | **%s** | %s | %d / %d | %d / %d | %s |\n",
			c.ID,
			c.ID,
			sanitize.TableCell(c.PkgPath),
			sanitize.TableCell(c.Verdict),
			sanitize.TableCell(c.Scope),
			c.ProvedCount,
			c.RefusedCount,
			c.PremisesCount,
			c.PremisesTestedCount,
			sanitize.TableCell(c.ProverName)))
	}
	if picker := page.Picker(rawPath); picker != "" {
		b.WriteString("\n" + picker + "\n")
	}
	return b.String()
}

func renderTrustedPaths() string {
	paths := TrustedPaths()
	var b strings.Builder
	b.WriteString("# Cleared Packages (`gnoweb -trusted-paths`)\n\n")
	b.WriteString("Non-revoked, full-package `PROVED` packages attested by curated verifiers with zero unchecked premises or refusals. Untrusted submissions cannot overwrite or grief this list.\n\n")
	if paths == "" {
		b.WriteString("_No packages currently satisfy full-package curated PROVED criteria._\n\n")
	} else {
		b.WriteString("```text\n" + paths + "\n```\n\n")
		csv := strings.ReplaceAll(paths, "\n", ",")
		b.WriteString("## gnoweb Flag Snippet\n\n")
		b.WriteString("```bash\ngnoweb -trusted-paths=" + csv + "\n```\n\n")
	}
	b.WriteString("[Back to Registry](/r/ltzmaxwell/gnosight/registry) · [Security Bounties](/r/ltzmaxwell/gnosight/bounties)\n")
	return b.String()
}

func renderCert(id string) string {
	v := certs.Get(id)
	if v == nil {
		return "# Certificate Not Found: " + sanitize.InlineCode(id) + "\n\nReturn to [GnoSight Proof Registry](/r/ltzmaxwell/gnosight/registry)."
	}
	c := v.(*Certificate)
	var b strings.Builder
	b.WriteString(ufmt.Sprintf("# Certificate %s — **%s** (%s)\n\n",
		sanitize.InlineCode(c.ID),
		sanitize.InlineText(c.Verdict),
		sanitize.InlineCode(c.Scope)))
	if c.Revoked {
		b.WriteString(ufmt.Sprintf("> [!WARNING]\n> **REVOKED** by %s at `%d`: %s\n\n",
			sanitize.InlineCode(c.RevokedBy.String()),
			c.RevokedAt,
			sanitize.InlineText(c.RevokedReason)))
	}
	b.WriteString(ufmt.Sprintf("- **Package:** %s\n", sanitize.InlineCode(c.PkgPath)))
	b.WriteString(ufmt.Sprintf("- **Source Hash:** %s\n", sanitize.InlineCode(c.SrcHash)))
	b.WriteString(ufmt.Sprintf("- **Schema:** %s | **Prover:** %s %s | **GnoVM Commit:** %s\n",
		sanitize.InlineCode(c.Schema),
		sanitize.InlineCode(c.ProverName),
		sanitize.InlineCode(c.ProverVersion),
		sanitize.InlineCode(c.GnoVMCommit)))
	b.WriteString(ufmt.Sprintf("- **Backends:** %s | **Vacuity:** %s\n",
		sanitize.InlineCode(c.Backends),
		sanitize.InlineCode(c.VacuityStatus)))
	b.WriteString(ufmt.Sprintf("- **Counts:** Proved=%d · Assumed=%d · Unchecked Premises=%d · Tested Premises=%d · Refused=%d\n",
		c.ProvedCount, c.AssumedCount, c.PremisesCount, c.PremisesTestedCount, c.RefusedCount))
	b.WriteString(ufmt.Sprintf("- **Attester:** `%s` (curated=%t)\n", c.Attester, trustedAttesters.Has(c.Attester.String())))
	b.WriteString(ufmt.Sprintf("- **Artifact Hash:** %s\n", sanitize.InlineCode(c.CertHash)))
	if c.CertURL != "" {
		if safeURL := sanitize.URL(c.CertURL); safeURL != "" {
			b.WriteString(ufmt.Sprintf("- **Full Certificate JSON:** [%s](%s)\n", sanitize.InlineText(c.CertURL), safeURL))
		} else {
			b.WriteString(ufmt.Sprintf("- **Full Certificate JSON:** %s\n", sanitize.InlineCode(c.CertURL)))
		}
	}
	b.WriteString("\n## Honest Summary\n\n" + sanitize.Block(c.Summary) + "\n\n")
	b.WriteString(ufmt.Sprintf("[Revoke Certificate (`$help`)](/r/ltzmaxwell/gnosight/registry$help&func=RevokeCertificate&certID=%s) · [Back to Registry](/r/ltzmaxwell/gnosight/registry) · [Security Bounties](/r/ltzmaxwell/gnosight/bounties)\n", c.ID))
	return b.String()
}
