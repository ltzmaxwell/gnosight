package bounties

import (
	"strings"

	"gno.land/p/nt/avl/pager/v0"
	"gno.land/p/nt/avl/rotree/v0"
	"gno.land/p/nt/ufmt/v0"
)

func fmtGnot(ugnot int64) string {
	whole := ugnot / 1_000_000
	frac := (ugnot % 1_000_000) / 10_000
	if frac < 10 {
		return ufmt.Sprintf("%d.0%d GNOT", whole, frac)
	}
	return ufmt.Sprintf("%d.%d GNOT", whole, frac)
}

// Render renders gnoweb views for GnoSight security bounties.
func Render(path string) string {
	path = strings.TrimSpace(path)
	if path == "" || strings.HasPrefix(path, "?") {
		return renderIndex(path)
	}
	if strings.HasPrefix(path, "bounty/") {
		return renderBounty(strings.TrimPrefix(path, "bounty/"))
	}
	if bountyMap.Has(path) {
		return renderBounty(path)
	}
	return "# 404 — Bounty Not Found\n\nReturn to [GnoSight Bounties](/r/ltzmaxwell/gnosight/bounties)."
}

func renderIndex(rawPath string) string {
	var b strings.Builder
	b.WriteString("# GnoSight Security Bounties (`/r/ltzmaxwell/gnosight/bounties`)\n\n")
	b.WriteString("Native `ugnot` bug bounty & formal counterexample escrow with SHA-256 commit-reveal anti-front-running.\n\n")
	b.WriteString(ufmt.Sprintf("- **Active Bounties:** %d\n", bountyMap.Size()))
	b.WriteString(ufmt.Sprintf("- **Locked Escrow:** %s (`%d ugnot`)\n", fmtGnot(totalEscrow), totalEscrow))
	b.WriteString(ufmt.Sprintf("- **Lifetime Paid:** %s (`%d ugnot`)\n\n", fmtGnot(totalPaid), totalPaid))

	if bountyMap.Size() == 0 {
		b.WriteString("_No security bounties posted yet._\n")
		return b.String()
	}

	ro := rotree.Wrap(bountyMap, nil)
	p := pager.NewPager(ro, 20, true)
	page := p.MustGetPageByPath(rawPath)

	b.WriteString("| ID | Package | Remaining | Paid | Open Reports | Title |\n")
	b.WriteString("| :--- | :--- | ---: | ---: | :---: | :--- |\n")
	for _, item := range page.Items {
		bt := item.Value.(*Bounty)
		b.WriteString(ufmt.Sprintf("| [%s](/r/ltzmaxwell/gnosight/bounties:%s) | `%s` | **%s** | %s | %d | %s |\n",
			bt.ID, bt.ID, bt.PkgPath, fmtGnot(bt.Remaining), fmtGnot(bt.PaidOut), bt.OpenReports, bt.Title))
	}
	if picker := page.Picker(rawPath); picker != "" {
		b.WriteString("\n" + picker + "\n")
	}
	return b.String()
}

func renderBounty(id string) string {
	v := bountyMap.Get(id)
	if v == nil {
		return "# Bounty Not Found: `" + id + "`\n"
	}
	bt := v.(*Bounty)
	var b strings.Builder
	b.WriteString(ufmt.Sprintf("# %s (`%s`)\n\n", bt.Title, bt.ID))
	b.WriteString(ufmt.Sprintf("- **Target Package:** `%s` (`%s`)\n", bt.PkgPath, bt.SrcHash))
	b.WriteString(ufmt.Sprintf("- **Sponsor:** `%s` | **Active:** `%t`\n", bt.Sponsor, bt.Active))
	b.WriteString(ufmt.Sprintf("- **Escrow Remaining:** **%s** (Funded: %s · Paid: %s)\n", fmtGnot(bt.Remaining), fmtGnot(bt.TotalFunded), fmtGnot(bt.PaidOut)))
	b.WriteString(ufmt.Sprintf("- **Severity Caps:** Critical %s · High %s · Medium %s\n", fmtGnot(bt.CriticalMax), fmtGnot(bt.HighMax), fmtGnot(bt.MediumMax)))
	b.WriteString(ufmt.Sprintf("- **Expires (Unix):** `%d` | **Open Reports:** `%d`\n\n", bt.ExpiresAt, bt.OpenReports))
	b.WriteString("## Target Invariants & Scope\n\n" + bt.TargetInvariants + "\n\n")
	b.WriteString("[Back to Bounties](/r/ltzmaxwell/gnosight/bounties) · [Proof Registry](/r/ltzmaxwell/gnosight/registry)\n")
	return b.String()
}
