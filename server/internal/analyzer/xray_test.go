package analyzer

import "testing"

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
	for _, want := range []string{"GNO-001", "GNO-002", "GNO-003", "GNO-004", "GNO-005"} {
		if !rules[want] {
			t.Fatalf("expected finding %s, got %+v", want, rep.Findings)
		}
	}
}
