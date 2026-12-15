package bounties

import (
	"chain"
	"chain/banker"
	"strings"
	"testing"
	"time"

	"gno.land/p/nt/testutils/v0"
	"gno.land/p/nt/uassert/v0"
)

var (
	sponsor  = testutils.TestAddress("sponsor")
	whitehat = testutils.TestAddress("whitehat")
	thief    = testutils.TestAddress("thief")
)

func advanceTime(sec int64) {
	ctx := testing.GetContext()
	ctx.Time = ctx.Time.Add(time.Duration(sec) * time.Second)
	ctx.Height++
	testing.SetContext(ctx)
}

func TestBountyCommitRevealPayoutAndNoRugWithdrawal(cur realm, t *testing.T) {
	now := time.Now().Unix()
	realmAddr := cur.Address()
	ro := banker.NewReadonlyBanker()

	// 1. Sponsor locks 500 GNOT security bounty on GnoCast markets.
	deposit := int64(500_000_000)
	testing.IssueCoins(realmAddr, chain.Coins{{Denom: "ugnot", Amount: deposit}})
	testing.SetRealm(testing.NewUserRealm(sponsor))
	testing.SetOriginSend(chain.Coins{{Denom: "ugnot", Amount: deposit}})
	bid := CreateBounty(
		cross(cur),
		"gno.land/r/ltzmaxwell/gnocast/markets",
		"sha256:gnocast123",
		"Break GnoCast 1:1 Vault Solvency Invariant",
		"Demonstrate any valid tx sequence where totalYES != collateral or vault drains.",
		now+86_400,
		deposit,
		200_000_000,
		50_000_000,
	)
	uassert.Equal(t, "bnt-000001", bid)

	// 2. Whitehat commits front-run-proof hash.
	payload := "PoC: overflow edge case in custom rounding path"
	salt := "s3cr3t-salt-99"
	commit := ComputeCommitHash(whitehat, payload, salt)

	testing.SetRealm(testing.NewUserRealm(whitehat))
	testing.SetOriginSend(chain.Coins{})
	rid := CommitReport(cross(cur), bid, "HIGH", commit)

	// Thief cannot reveal whitehat's commit!
	testing.SetRealm(testing.NewUserRealm(thief))
	uassert.AbortsWithMessage(t, cur, "bounties: only reporter can reveal", func() {
		RevealReport(cross(cur), bid, rid, payload, salt)
	})

	// Wrong salt fails reveal.
	testing.SetRealm(testing.NewUserRealm(whitehat))
	uassert.AbortsWithMessage(t, cur, "bounties: reveal does not match commitHash", func() {
		RevealReport(cross(cur), bid, rid, payload, "wrong-salt")
	})

	// Valid reveal succeeds!
	RevealReport(cross(cur), bid, rid, payload, salt)

	// 3. Even after expiry, sponsor CANNOT rug-pull funds while report is open!
	advanceTime(86_500)
	testing.SetRealm(testing.NewUserRealm(sponsor))
	uassert.AbortsWithMessage(t, cur, "bounties: cannot withdraw while open or disputed reports are pending", func() {
		WithdrawExpired(cross(cur), bid)
	})

	// 4. Sponsor rejects unfairly -> whitehat disputes -> arbiter resolves and pays 150 GNOT even while paused!
	RejectReport(cross(cur), bid, rid, "claim not reproducible")
	testing.SetRealm(testing.NewUserRealm(whitehat))
	DisputeRejection(cross(cur), bid, rid, "reproduces under gno test -v with exact trace")

	testing.SetRealm(testing.NewUserRealm(DefaultOwnerAddr))
	Pause(cross(cur))

	whBefore := ro.GetCoin(whitehat, "ugnot")
	paid := ApprovePayout(cross(cur), bid, rid, 150_000_000, "Confirmed High severity issue by Security Council")
	uassert.Equal(t, int64(150_000_000), paid)
	uassert.Equal(t, whBefore+150_000_000, ro.GetCoin(whitehat, "ugnot"))

	// 5. Now with OpenReports == 0 and expired, sponsor reclaims remaining 350 GNOT even while paused!
	spBefore := ro.GetCoin(sponsor, "ugnot")
	testing.SetRealm(testing.NewUserRealm(sponsor))
	refunded := WithdrawExpired(cross(cur), bid)
	uassert.Equal(t, int64(350_000_000), refunded)
	uassert.Equal(t, spBefore+350_000_000, ro.GetCoin(sponsor, "ugnot"))

	locked, totalP, _ := VaultStats()
	uassert.Equal(t, int64(0), locked)
	uassert.Equal(t, int64(150_000_000), totalP)
	uassert.True(t, strings.Contains(Render(bid), "Break GnoCast"))
}
