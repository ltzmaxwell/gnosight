package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnalyzeDetectsGnoVMSecurityAndOverlays(t *testing.T) {
	src := `package vuln

import (
	"chain"
	"chain/banker"
	"chain/runtime/unsafe"
)

var (
	leakedBanker banker.Banker
	totalPaid    int64
	items        []int
)

// @ requires amt > 0
// @ ensures totalPaid >= old(totalPaid)
func BadWithdraw(cur realm, amt int64) {
	sent := unsafe.OriginSend()
	_ = sent
	leakedBanker = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	leakedBanker.SendCoins(cur.Address(), cur.Previous().Address(), chain.Coins{{"ugnot", amt}})
	totalPaid += amt
	x := amt
	cb := func() int64 { return x + 1 }
	_ = cb()
	for i := 0; i < 10; i++ {
		items = append(items, i)
	}
}
`
	rep := Analyze("vuln.gno", src)
	if rep.ParseError != "" {
		t.Fatalf("unexpected parse error: %s", rep.ParseError)
	}
	if len(rep.PersistedVars) != 3 {
		t.Fatalf("expected 3 persisted vars, got %d", len(rep.PersistedVars))
	}
	if len(rep.Specs) != 2 {
		t.Fatalf("expected 2 gnoprove specs, got %d", len(rep.Specs))
	}
	if len(rep.ClosureCaptures) != 1 || rep.ClosureCaptures[0].VarName != "x" {
		t.Fatalf("expected closure capture of x, got %+v", rep.ClosureCaptures)
	}

	rules := map[string]bool{}
	for _, f := range rep.Findings {
		rules[f.RuleID] = true
	}
	for _, want := range []string{"GNO-001", "GNO-002", "GNO-003", "GNO-004", "GNO-005", "GNO-006"} {
		if !rules[want] {
			t.Fatalf("expected finding %s, got %+v", want, rep.Findings)
		}
	}
}

func TestAnalyzeDetectsExtendedRulesGNO006ThroughGNO011(t *testing.T) {
	src := `package extended

import (
	"chain/banker"
	"strings"

	"gno.land/p/demo/tokens/grc721"
	"gno.land/p/nt/ufmt/v0"
)

// GNO-009: Exported NFT token handle exposes direct Mint/Burn!
var BadgeToken = grc721.NewBasicNFT("Badge", "BDG")
var latestTitle string

// GNO-006 (no cur.IsCurrent) + GNO-010 (coin-handling realm non-payable missing coin guard)
// + GNO-011 (parameter shadows cap)
func SetTitle(cur realm, title string, cap int) {
	_ = cap
	_ = banker.NewReadonlyBanker()
	latestTitle = title
}

// GNO-008 (strings.Repeat with unclamped subtraction) + GNO-011 (unsupported %06d verb & local cur)
func FormatID(id string) string {
	cur := strings.Repeat("0", 6-len(id)) + id
	return ufmt.Sprintf("ID-%06d-%s", 42, cur)
}

// GNO-007 (Render interpolates untrusted state without p/nt/markdown/sanitize/v0)
func Render(path string) string {
	return "# " + latestTitle + "\n" + ufmt.Sprintf("path: %s", path)
}
`
	rep := Analyze("extended.gno", src)
	if rep.ParseError != "" {
		t.Fatalf("unexpected parse error: %s", rep.ParseError)
	}
	rules := map[string]int{}
	for _, f := range rep.Findings {
		rules[f.RuleID]++
	}
	for _, want := range []string{"GNO-006", "GNO-007", "GNO-008", "GNO-009", "GNO-010", "GNO-011"} {
		if rules[want] == 0 {
			t.Fatalf("expected finding %s, got %+v", want, rep.Findings)
		}
	}
	if rules["GNO-011"] < 3 {
		t.Fatalf("expected at least 3 GNO-011 findings (cap param, cur local, %%06d verb), got %d: %+v", rules["GNO-011"], rep.Findings)
	}
}

func TestAnalyzeZeroFalsePositivesOnHardenedRealms(t *testing.T) {
	// Dogfood GNO-001..GNO-011 on our own hardened GnoSight realms (and GnoCast when co-located).
	targets := []string{
		filepath.Join("..", "..", "..", "contracts", "examples", "gno.land", "r", "ltzmaxwell", "gnosight", "registry", "registry.gno"),
		filepath.Join("..", "..", "..", "contracts", "examples", "gno.land", "r", "ltzmaxwell", "gnosight", "registry", "render.gno"),
		filepath.Join("..", "..", "..", "contracts", "examples", "gno.land", "r", "ltzmaxwell", "gnosight", "bounties", "bounties.gno"),
		filepath.Join("..", "..", "..", "contracts", "examples", "gno.land", "r", "ltzmaxwell", "gnosight", "bounties", "render.gno"),
	}
	// Also check co-located GnoCast contracts if present in parent workspace.
	gnocastCandidates := []string{
		filepath.Join("..", "..", "..", "..", "gnocast", "contracts", "examples", "gno.land", "p", "ltzmaxwell", "gnocast", "fpmm", "fpmm.gno"),
		filepath.Join("..", "..", "..", "..", "gnocast", "contracts", "examples", "gno.land", "r", "ltzmaxwell", "gnocast", "oracle", "oracle.gno"),
		filepath.Join("..", "..", "..", "..", "gnocast", "contracts", "examples", "gno.land", "r", "ltzmaxwell", "gnocast", "oracle", "render.gno"),
		filepath.Join("..", "..", "..", "..", "gnocast", "contracts", "examples", "gno.land", "r", "ltzmaxwell", "gnocast", "markets", "markets.gno"),
		filepath.Join("..", "..", "..", "..", "gnocast", "contracts", "examples", "gno.land", "r", "ltzmaxwell", "gnocast", "markets", "render.gno"),
	}
	for _, p := range gnocastCandidates {
		if _, err := os.Stat(p); err == nil {
			targets = append(targets, p)
		}
	}

	for _, path := range targets {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		rep := Analyze(filepath.Base(path), string(raw))
		if rep.ParseError != "" {
			t.Fatalf("parse %s: %s", path, rep.ParseError)
		}
		if len(rep.Findings) != 0 {
			t.Errorf("expected 0 findings on hardened contract %s, got %d: %+v", path, len(rep.Findings), rep.Findings)
		}
	}
}
