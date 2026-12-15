// Package bounties implements GnoSight's native ugnot Security Bounty and
// Commit-Reveal Counterexample Escrow on gno.land.
//
// Why Commit-Reveal?
// Submitting a plaintext exploit or formal counterexample on a public chain invites
// front-running. Whitehats first commit sha256(reporter + ":" + payload + ":" + salt)
// on-chain, locking attribution before revealing.
//
// Security guarantees:
//   - Every crossing function validates cur.IsCurrent() to block forged/stale realm handles.
//   - Payable calls enforce runtime.AssertOriginCall() + cur.Previous().IsUserCall().
//   - Non-payable user calls strictly refuse accidentally attached coins.
//   - Session keys are blocked from admin and escrow-resolution operations.
//   - Each report may be escalated to the Security Arbiter Council at most once (DisputedOnce),
//     preventing infinite dispute-rejection loops that lock sponsor funds forever.
//   - Banker instances are never persisted across transactions.
//   - Sponsors cannot withdraw funds while open or disputed reports are pending.
//   - Emergency Pause never blocks ApprovePayout, ArbiterResolve, or WithdrawExpired.
package bounties

import (
	"chain"
	"chain/banker"
	"chain/runtime"
	"chain/runtime/unsafe"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"gno.land/p/nt/avl/v0"
	"gno.land/p/nt/ownable/v0"
	"gno.land/p/nt/ufmt/v0"
)

const (
	DefaultOwnerAddr address = "g1xnv893735y5ef0we0e8w3empa55lnvkfcmn3qs"

	MinBountyDeposit int64 = 10_000_000 // 10 GNOT minimum
	minDurationSec   int64 = 3_600      // 1 hour
	maxDurationSec   int64 = 365 * 86_400

	SeverityCritical = "CRITICAL"
	SeverityHigh     = "HIGH"
	SeverityMedium   = "MEDIUM"

	ReportCommitted = "COMMITTED"
	ReportRevealed  = "REVEALED"
	ReportDisputed  = "DISPUTED"
	ReportPaid      = "PAID"
	ReportRejected  = "REJECTED"

	maxTitleLen   = 180
	maxScopeLen   = 1000
	maxPayloadLen = 1000
	maxNoteLen    = 512
)

// Report tracks one whitehat / prover counterexample disclosure.
type Report struct {
	ID             string
	BountyID       string
	Reporter       address
	Severity       string
	CommitHash     string // hex sha256(reporter + ":" + payload + ":" + salt)
	Payload        string // populated on RevealReport
	Status         string
	DisputedOnce   bool // prevents infinite re-dispute griefing after final arbiter rejection
	CommittedAt    int64
	RevealedAt     int64
	Payout         int64
	ResolutionNote string
}

// Bounty holds an active GNOT security escrow attached to a deployed gno.land package.
type Bounty struct {
	ID               string
	PkgPath          string
	SrcHash          string
	Title            string
	TargetInvariants string
	Sponsor          address
	TotalFunded      int64
	Remaining        int64
	PaidOut          int64
	CriticalMax      int64
	HighMax          int64
	MediumMax        int64
	CreatedAt        int64
	ExpiresAt        int64
	Active           bool
	OpenReports      int // blocks sponsor withdrawal while reports are pending review/dispute
	ReportSeq        int64
	Reports          *avl.Tree // reportID -> *Report
}

var (
	owner       = ownable.NewWithAddress(DefaultOwnerAddr)
	paused      bool
	arbiters    = avl.NewTree() // addr string -> bool
	bountySeq   int64
	bountyMap   = avl.NewTree() // bountyID ("bnt-000001") -> *Bounty
	totalEscrow int64           // total ugnot currently held across all bounties
	totalPaid   int64           // lifetime ugnot paid out to researchers
)

func init() {
	arbiters.Set(DefaultOwnerAddr.String(), true)
}

func formatID(prefix string, seq int64) string {
	s := strconv.FormatInt(seq, 10)
	for len(s) < 6 {
		s = "0" + s
	}
	return prefix + s
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return len(s) > 0
}

func normalizeSeverity(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case SeverityCritical:
		return SeverityCritical
	case SeverityHigh:
		return SeverityHigh
	case SeverityMedium:
		return SeverityMedium
	default:
		panic("bounties: severity must be CRITICAL, HIGH, or MEDIUM")
	}
}

func assertCurrent(cur realm) {
	if !cur.IsCurrent() {
		panic("bounties: stale or forged realm handle")
	}
}

func assertNotSessionKey() {
	_, _, _, isSession := runtime.GetSessionInfo()
	if isSession {
		panic("bounties: session keys cannot perform admin or escrow resolution actions")
	}
}

func assertNoCoins(cur realm) {
	if cur.Previous().IsUserCall() && len(unsafe.OriginSend()) > 0 {
		panic("bounties: non-payable call refuses attached coins")
	}
}

func requireExactUgnot(cur realm) (address, int64) {
	prev := cur.Previous()
	if !prev.IsUserCall() {
		panic("bounties: payable calls must come directly from an EOA")
	}
	sent := unsafe.OriginSend()
	if len(sent) != 1 || sent[0].Denom != "ugnot" || sent[0].Amount <= 0 {
		panic("bounties: must send single positive ugnot payment")
	}
	return prev.Address(), sent[0].Amount
}

// ComputeCommitHash returns the canonical hex SHA-256 commit digest for reporter + payload + salt.
func ComputeCommitHash(reporter address, payload string, salt string) string {
	sum := sha256.Sum256([]byte(reporter.String() + ":" + payload + ":" + salt))
	return hex.EncodeToString(sum[:])
}

// Pause halts new bounty creation and top-ups (never payouts, reveals, or expired withdrawals).
func Pause(cur realm) {
	assertCurrent(cur)
	assertNotSessionKey()
	assertNoCoins(cur)
	owner.AssertOwnedBy(cur.Previous().Address())
	paused = true
}

// Unpause resumes normal operation (admin only).
func Unpause(cur realm) {
	assertCurrent(cur)
	assertNotSessionKey()
	assertNoCoins(cur)
	owner.AssertOwnedBy(cur.Previous().Address())
	paused = false
}

// AddArbiter adds a security council arbiter for disputed reports (admin only).
func AddArbiter(cur realm, addr address) {
	assertCurrent(cur)
	assertNotSessionKey()
	assertNoCoins(cur)
	owner.AssertOwnedBy(cur.Previous().Address())
	if !addr.IsValid() {
		panic("bounties: invalid arbiter address")
	}
	arbiters.Set(addr.String(), true)
}

// CreateBounty locks attached ugnot in escrow for security/counterexample disclosures on pkgPath.
func CreateBounty(
	cur realm,
	pkgPath string,
	srcHash string,
	title string,
	targetInvariants string,
	expiresAt int64,
	criticalMax int64,
	highMax int64,
	mediumMax int64,
) string {
	assertCurrent(cur)
	if paused {
		panic("bounties: paused")
	}
	pkgPath = strings.TrimSpace(pkgPath)
	srcHash = strings.TrimSpace(srcHash)
	title = strings.TrimSpace(title)
	targetInvariants = strings.TrimSpace(targetInvariants)
	if !strings.HasPrefix(pkgPath, "gno.land/") {
		panic("bounties: pkgPath must start with gno.land/")
	}
	if srcHash == "" {
		panic("bounties: srcHash required")
	}
	if len(title) == 0 || len(title) > maxTitleLen {
		panic("bounties: invalid title length")
	}
	if len(targetInvariants) == 0 || len(targetInvariants) > maxScopeLen {
		panic("bounties: invalid targetInvariants length")
	}
	now := time.Now().Unix()
	if expiresAt < now+minDurationSec || expiresAt > now+maxDurationSec {
		panic("bounties: expiresAt out of range")
	}

	runtime.AssertOriginCall()
	sponsor, amt := requireExactUgnot(cur)
	if amt < MinBountyDeposit {
		panic(ufmt.Sprintf("bounties: deposit must be >= %d ugnot", MinBountyDeposit))
	}

	if criticalMax <= 0 || criticalMax > amt {
		criticalMax = amt
	}
	if highMax <= 0 || highMax > criticalMax {
		highMax = (amt * 40) / 100
	}
	if mediumMax <= 0 || mediumMax > highMax {
		mediumMax = (amt * 15) / 100
	}

	bountySeq++
	id := formatID("bnt-", bountySeq)
	b := &Bounty{
		ID:               id,
		PkgPath:          pkgPath,
		SrcHash:          srcHash,
		Title:            title,
		TargetInvariants: targetInvariants,
		Sponsor:          sponsor,
		TotalFunded:      amt,
		Remaining:        amt,
		CriticalMax:      criticalMax,
		HighMax:          highMax,
		MediumMax:        mediumMax,
		CreatedAt:        now,
		ExpiresAt:        expiresAt,
		Active:           true,
		Reports:          avl.NewTree(),
	}
	bountyMap.Set(id, b)
	totalEscrow += amt

	chain.Emit(
		"BountyCreated",
		"bounty_id", id,
		"pkg_path", pkgPath,
		"src_hash", srcHash,
		"sponsor", sponsor.String(),
		"title", title,
		"amount", strconv.FormatInt(amt, 10),
		"expires_at", strconv.FormatInt(expiresAt, 10),
		"timestamp", strconv.FormatInt(now, 10),
	)
	return id
}

// TopUpBounty adds additional ugnot escrow to an active bounty.
func TopUpBounty(cur realm, bountyID string) int64 {
	assertCurrent(cur)
	if paused {
		panic("bounties: paused")
	}
	b := mustBounty(bountyID)
	if !b.Active || time.Now().Unix() >= b.ExpiresAt {
		panic("bounties: bounty is no longer active")
	}
	runtime.AssertOriginCall()
	funder, amt := requireExactUgnot(cur)

	b.TotalFunded += amt
	b.Remaining += amt
	totalEscrow += amt

	chain.Emit(
		"BountyToppedUp",
		"bounty_id", b.ID,
		"funder", funder.String(),
		"amount", strconv.FormatInt(amt, 10),
		"remaining", strconv.FormatInt(b.Remaining, 10),
	)
	return b.Remaining
}

// CommitReport locks a front-run-proof SHA-256 commitment to a security or counterexample disclosure.
func CommitReport(cur realm, bountyID string, severity string, commitHash string) string {
	assertCurrent(cur)
	assertNoCoins(cur)
	b := mustBounty(bountyID)
	if !b.Active || time.Now().Unix() >= b.ExpiresAt {
		panic("bounties: bounty not accepting reports")
	}
	sev := normalizeSeverity(severity)
	commitHash = strings.ToLower(strings.TrimSpace(commitHash))
	if len(commitHash) != 64 || !isLowerHex(commitHash) {
		panic("bounties: commitHash must be 64-char hex sha256")
	}
	reporter := cur.Previous().Address()
	now := time.Now().Unix()

	b.ReportSeq++
	rid := formatID("rpt-", b.ReportSeq)
	r := &Report{
		ID:          rid,
		BountyID:    b.ID,
		Reporter:    reporter,
		Severity:    sev,
		CommitHash:  commitHash,
		Status:      ReportCommitted,
		CommittedAt: now,
	}
	b.Reports.Set(rid, r)
	b.OpenReports++

	chain.Emit(
		"ReportCommitted",
		"bounty_id", b.ID,
		"report_id", rid,
		"reporter", reporter.String(),
		"severity", sev,
		"commit_hash", commitHash,
		"timestamp", strconv.FormatInt(now, 10),
	)
	return rid
}

// RevealReport proves authorship of a prior commit by supplying the original payload and salt.
func RevealReport(cur realm, bountyID string, reportID string, payload string, salt string) {
	assertCurrent(cur)
	assertNoCoins(cur)
	b := mustBounty(bountyID)
	r := mustReport(b, reportID)
	caller := cur.Previous().Address()
	if caller != r.Reporter {
		panic("bounties: only reporter can reveal")
	}
	if r.Status != ReportCommitted {
		panic("bounties: report is not in COMMITTED state")
	}
	if len(payload) == 0 || len(payload) > maxPayloadLen {
		panic("bounties: invalid payload length")
	}
	if ComputeCommitHash(r.Reporter, payload, salt) != r.CommitHash {
		panic("bounties: reveal does not match commitHash")
	}
	now := time.Now().Unix()
	r.Payload = payload
	r.Status = ReportRevealed
	r.RevealedAt = now

	chain.Emit(
		"ReportRevealed",
		"bounty_id", b.ID,
		"report_id", r.ID,
		"reporter", r.Reporter.String(),
		"timestamp", strconv.FormatInt(now, 10),
	)
}

// ApprovePayout releases ugnot directly from escrow to the researcher.
// Callable by the bounty sponsor (for COMMITTED/REVEALED) or an arbiter (for DISPUTED).
func ApprovePayout(cur realm, bountyID string, reportID string, amount int64, note string) int64 {
	assertCurrent(cur)
	assertNotSessionKey()
	assertNoCoins(cur)
	b := mustBounty(bountyID)
	r := mustReport(b, reportID)
	caller := cur.Previous().Address()

	isSponsor := caller == b.Sponsor
	isArb := arbiters.Has(caller.String())
	if r.Status == ReportDisputed {
		if !isArb {
			panic("bounties: only security arbiter may resolve disputed report")
		}
	} else if r.Status == ReportCommitted || r.Status == ReportRevealed {
		if !isSponsor {
			panic("bounties: only sponsor may approve non-disputed report")
		}
	} else {
		panic("bounties: report is already closed")
	}

	if amount <= 0 || amount > b.Remaining {
		panic("bounties: payout amount out of range")
	}
	note = strings.TrimSpace(note)
	if len(note) > maxNoteLen {
		panic("bounties: note too long")
	}

	// Effects strictly before SendCoins.
	r.Status = ReportPaid
	r.Payout = amount
	r.ResolutionNote = note
	b.Remaining -= amount
	b.PaidOut += amount
	b.OpenReports--
	totalEscrow -= amount
	totalPaid += amount
	if b.Remaining == 0 {
		b.Active = false
	}

	bk := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	bk.SendCoins(cur.Address(), r.Reporter, chain.Coins{{Denom: "ugnot", Amount: amount}})

	chain.Emit(
		"BountyPaid",
		"bounty_id", b.ID,
		"report_id", r.ID,
		"reporter", r.Reporter.String(),
		"amount", strconv.FormatInt(amount, 10),
		"note", note,
	)
	return amount
}

// RejectReport rejects a report with a transparent explanation. Researcher may escalate once via DisputeRejection.
func RejectReport(cur realm, bountyID string, reportID string, reason string) {
	assertCurrent(cur)
	assertNotSessionKey()
	assertNoCoins(cur)
	b := mustBounty(bountyID)
	r := mustReport(b, reportID)
	caller := cur.Previous().Address()
	if r.Status == ReportDisputed {
		if !arbiters.Has(caller.String()) {
			panic("bounties: only security arbiter may reject disputed report")
		}
	} else if r.Status == ReportCommitted || r.Status == ReportRevealed {
		if caller != b.Sponsor {
			panic("bounties: only sponsor may reject report")
		}
	} else {
		panic("bounties: report already closed")
	}
	reason = strings.TrimSpace(reason)
	if len(reason) == 0 || len(reason) > maxNoteLen {
		panic("bounties: rejection reason required")
	}
	r.Status = ReportRejected
	r.ResolutionNote = reason
	b.OpenReports--

	chain.Emit("ReportRejected", "bounty_id", b.ID, "report_id", r.ID, "reason", reason)
}

// DisputeRejection escalates a rejected report to the Security Arbiter Council.
// Each report may be disputed at most once to prevent infinite escrow-lockup griefing.
func DisputeRejection(cur realm, bountyID string, reportID string, reason string) {
	assertCurrent(cur)
	assertNoCoins(cur)
	b := mustBounty(bountyID)
	r := mustReport(b, reportID)
	if cur.Previous().Address() != r.Reporter {
		panic("bounties: only reporter may dispute rejection")
	}
	if r.Status != ReportRejected {
		panic("bounties: only REJECTED reports may be disputed")
	}
	if r.DisputedOnce {
		panic("bounties: report has already been disputed once")
	}
	if r.Payload == "" {
		panic("bounties: must reveal report before escalating dispute")
	}
	reason = strings.TrimSpace(reason)
	if len(reason) == 0 || len(reason) > maxNoteLen {
		panic("bounties: dispute reason must be 1..512 bytes")
	}
	r.DisputedOnce = true
	r.Status = ReportDisputed
	r.ResolutionNote = reason
	b.OpenReports++

	chain.Emit("ReportDisputed", "bounty_id", b.ID, "report_id", r.ID, "reporter", r.Reporter.String())
}

// WithdrawExpired returns unencumbered remaining funds to sponsor after ExpiresAt,
// strictly refusing withdrawal while any open or disputed report is pending.
func WithdrawExpired(cur realm, bountyID string) int64 {
	assertCurrent(cur)
	assertNotSessionKey()
	assertNoCoins(cur)
	b := mustBounty(bountyID)
	if cur.Previous().Address() != b.Sponsor {
		panic("bounties: only sponsor may withdraw")
	}
	if time.Now().Unix() < b.ExpiresAt {
		panic("bounties: bounty has not expired yet")
	}
	if b.OpenReports > 0 {
		panic("bounties: cannot withdraw while open or disputed reports are pending")
	}
	amt := b.Remaining
	if amt <= 0 {
		panic("bounties: no remaining funds")
	}

	b.Remaining = 0
	b.Active = false
	totalEscrow -= amt

	bk := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	bk.SendCoins(cur.Address(), b.Sponsor, chain.Coins{{Denom: "ugnot", Amount: amt}})

	chain.Emit("BountyWithdrawn", "bounty_id", b.ID, "sponsor", b.Sponsor.String(), "amount", strconv.FormatInt(amt, 10))
	return amt
}

// VaultStats returns aggregate bounty escrow metrics.
func VaultStats() (locked int64, paid int64, count int) {
	return totalEscrow, totalPaid, bountyMap.Size()
}

func mustBounty(id string) *Bounty {
	v := bountyMap.Get(id)
	if v == nil {
		panic(ufmt.Sprintf("bounties: unknown bounty %q", id))
	}
	return v.(*Bounty)
}

func mustReport(b *Bounty, rid string) *Report {
	v := b.Reports.Get(rid)
	if v == nil {
		panic(ufmt.Sprintf("bounties: unknown report %q", rid))
	}
	return v.(*Report)
}
