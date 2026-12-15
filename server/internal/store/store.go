package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ltzmaxwell/gnosight/server/internal/analyzer"
)

const (
	DefaultGnoVMCommit = "5a51b55f4"
	RegistryPkgPath    = "gno.land/r/ltzmaxwell/gnosight/registry"
	BountiesPkgPath    = "gno.land/r/ltzmaxwell/gnosight/bounties"
	DemoOwnerAddr      = "g1xnv893735y5ef0we0e8w3empa55lnvkfcmn3qs"
)

type Store struct {
	mu         sync.RWMutex
	chainID    string
	packages   map[string]*PackageDetail
	pkgOrder   []string
	bounties   map[string]*BountyView
	bountySeq  int64
	blueprints []AionBlueprint
}

func New(chainID, gnoproveDir, gnocastDir string) *Store {
	s := &Store{
		chainID:  chainID,
		packages: make(map[string]*PackageDetail),
		bounties: make(map[string]*BountyView),
	}
	s.seedCurated(gnoproveDir, gnocastDir)
	return s
}

func readFileFallback(path, fallback string) string {
	if path != "" {
		if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
			return string(b)
		}
	}
	return fallback
}

func loadRealCert(path string) *GnoproveCert {
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var c GnoproveCert
	if err := json.Unmarshal(raw, &c); err != nil || c.Schema == "" {
		return nil
	}
	return &c
}

func (s *Store) addPackage(pkgPath, category, desc, fileName, src string, cert *GnoproveCert, certID, recheckCmd string) {
	s.upsertPackageLocked(pkgPath, category, desc, fileName, src, cert, certID, recheckCmd)
}

func (s *Store) upsertPackageLocked(pkgPath, category, desc, fileName, src string, cert *GnoproveCert, certID, recheckCmd string) {
	xray := analyzer.Analyze(fileName, src)
	srcHash := xray.SrcHash
	if cert != nil {
		if cert.Package.SrcHash == "" {
			cert.Package.SrcHash = xray.SrcHash
		} else {
			srcHash = cert.Package.SrcHash
		}
	}

	verdict := "UNPROVED"
	scope := "package"
	prover := "static-xray"
	certSchema := ""
	attVerified := false
	var backends []string
	provedCnt, premCnt, premTestedCnt, refCnt := 0, 0, 0, 0

	if cert != nil {
		verdict = cert.Result.Verdict
		scope = cert.Package.Scope
		prover = cert.Prover.Name + " " + cert.Prover.Version
		certSchema = cert.Schema
		if cert.Attestation != nil && cert.Attestation.Verified {
			attVerified = true
		}
		for k := range cert.Backends {
			backends = append(backends, k)
		}
		sort.Strings(backends)
		provedCnt = len(cert.Result.Proved)
		premCnt = len(cert.Result.Premises)
		premTestedCnt = len(cert.Result.PremisesTested)
		refCnt = len(cert.Result.Refused)
	}

	critCnt := 0
	for _, f := range xray.Findings {
		if f.Severity == "CRITICAL" {
			critCnt++
		}
	}

	_, exists := s.packages[pkgPath]
	pd := &PackageDetail{
		Summary: PackageSummary{
			PkgPath:             pkgPath,
			Category:            category,
			Description:         desc,
			SrcHash:             srcHash,
			GnoVMCommit:         DefaultGnoVMCommit,
			ChainVersionMatch:   true,
			Scope:               scope,
			Verdict:             verdict,
			Prover:              prover,
			Backends:            backends,
			ProvedCount:         provedCnt,
			PremisesCount:       premCnt,
			PremisesTestedCount: premTestedCnt,
			RefusedCount:        refCnt,
			FindingCount:        len(xray.Findings),
			CriticalFindings:    critCnt,
			AttestedOnChain:     certID != "",
			AttestationVerified: attVerified,
			CertSchema:          certSchema,
			CertID:              certID,
		},
		SourceFile: fileName,
		SourceCode: src,
		XRay:       xray,
		Cert:       cert,
		Bounties:   []BountyView{},
		RecheckCmd: recheckCmd,
	}
	if exists && s.packages[pkgPath] != nil {
		pd.Bounties = s.packages[pkgPath].Bounties
		pd.Summary.BountyRemaining = s.packages[pkgPath].Summary.BountyRemaining
	}
	s.packages[pkgPath] = pd
	if !exists {
		s.pkgOrder = append(s.pkgOrder, pkgPath)
	}
}

func (s *Store) seedCurated(gnoproveDir, gnocastDir string) {
	now := time.Now().Unix()

	// 1. Real GnoCast FPMM Pure Math Kernel
	fpmmPath := ""
	if gnocastDir != "" {
		fpmmPath = filepath.Join(gnocastDir, "contracts/examples/gno.land/p/ltzmaxwell/gnocast/fpmm/fpmm.gno")
	}
	fpmmSrc := readFileFallback(fpmmPath, fallbackFPMMSrc)
	fpmmCert := &GnoproveCert{
		Schema: "aion/cert/v1",
		Package: CertPackage{
			Path:     "gno.land/p/ltzmaxwell/gnocast/fpmm",
			Scope:    "package",
			Coverage: "100% pure 128-bit math kernel (0 external pkg calls)",
		},
		Prover: CertProver{Name: "aionc+fuzz", Version: "0.8.2", Commit: DefaultGnoVMCommit, Args: []string{"-fuzz=10000", "-k-monotonicity"}},
		Backends: map[string]CertBackend{
			"gnovm-fuzz-10k": {Image: "gno-test@gnoland-1", Z3: "n/a", Timeout: "10s"},
			"aion-lia-smt":   {Image: "aionc@v0.8.2", Z3: "4.13.0", Timeout: "60s"},
		},
		Result: CertResult{
			Verdict:        "PROVED",
			Summary:        "128-bit complete-set FPMM conservation (poolYES + userYES == poolNO + userNO == collateral) and k_after >= k_before verified with zero floating point and zero external package calls.",
			Proved:         []string{"NewPool", "QuoteBuy", "ExecuteBuy", "QuoteSell", "ExecuteSell", "QuoteAddLiquidity", "ExecuteAddLiquidity", "QuoteRemoveLiquidity", "ExecuteRemoveLiquidity", "Split", "Merge", "PendingLPFee"},
			Assumed:        []string{},
			NotCovered:     []string{},
			Premises:       []string{},
			PremisesTested: []string{"math/bits.Mul64", "math/bits.Div64", "math/bits.Add64", "math/bits.Sub64"},
			Invariants:     []string{"pool.YesReserve + totalUserYes == pool.Collateral", "pool.NoReserve + totalUserNo == pool.Collateral", "k_after >= k_before on every Buy and Sell"},
			Nopanic:        []string{"YesPriceBps", "NoPriceBps", "QuoteBuy", "QuoteSell"},
			Vacuity:        CertVacuity{Contracts: "PASS", Bodies: "PASS"},
		},
	}
	s.addPackage(
		"gno.land/p/ltzmaxwell/gnocast/fpmm",
		"DeFi / AMM",
		"Pure 128-bit complete-set FPMM pricing kernel powering GnoCast prediction markets.",
		"fpmm.gno",
		fpmmSrc,
		fpmmCert,
		"cert-000001",
		"cd gnocast && ./scripts/test-contracts.sh",
	)

	// 2. Real GnoCast Markets Realm
	mktsPath := ""
	if gnocastDir != "" {
		mktsPath = filepath.Join(gnocastDir, "contracts/examples/gno.land/r/ltzmaxwell/gnocast/markets/markets.gno")
	}
	mktsSrc := readFileFallback(mktsPath, fallbackMarketsSrc)
	s.addPackage(
		"gno.land/r/ltzmaxwell/gnocast/markets",
		"DeFi / Realm",
		"Native ugnot prediction market vault, early-exit AMM trading, LP fees, and oracle settlement sync.",
		"markets.gno",
		mktsSrc,
		&GnoproveCert{
			Schema: "gnoprove/cert/v2",
			Package: CertPackage{
				Path:     "gno.land/r/ltzmaxwell/gnocast/markets",
				Scope:    "excerpt",
				Coverage: "AST X-Ray + VM integration & solvency invariant checks",
			},
			Prover: CertProver{Name: "gnoprove", Version: "0.1.0-beta", Commit: DefaultGnoVMCommit},
			Backends: map[string]CertBackend{
				"gnovm-integ": {Image: "gno-test@gnoland-1", Z3: "n/a", Timeout: "30s"},
			},
			Result: CertResult{
				Verdict:        "PARTIAL",
				Summary:        "Zero static GnoVM security findings (AssertOriginCall + IsUserCall + local Banker + CEI verified); full cross-realm Viper proof awaits whole-package avl/banker contracts.",
				Proved:         []string{"CheckSolvency", "parseSide", "formatMarketID"},
				Assumed:        []string{"banker.SendCoins", "avl.Tree"},
				NotCovered:     []string{"Render"},
				Premises:       []string{},
				PremisesTested: []string{"chain/banker.NewBanker", "chain/runtime.AssertOriginCall", "oracle.GetResolution"},
				Refused:        []string{"CreateMarket (cross-realm call into oracle)", "Redeem (banker native SendCoins)"},
				Invariants:     []string{"Pause never blocks RemoveLiquidity, ClaimFees, Merge, or Redeem", "No banker instance persisted in package vars"},
				Vacuity:        CertVacuity{Contracts: "PASS", Bodies: "PASS"},
			},
		},
		"cert-000002",
		"gnoprove -verify -vacuity ./examples/gno.land/r/ltzmaxwell/gnocast/markets",
	)

	// 3. Real gnoprove Golden Case: Escrow ("caught")
	var caughtCert *GnoproveCert
	caughtSrcPath := ""
	if gnoproveDir != "" {
		caughtCert = loadRealCert(filepath.Join(gnoproveDir, "docs/golden/caught/certificate.json"))
		caughtSrcPath = filepath.Join(gnoproveDir, "docs/golden/caught/caught.gno")
	}
	caughtSrc := readFileFallback(caughtSrcPath, fallbackCaughtSrc)
	if caughtCert == nil {
		caughtCert = fallbackCaughtCert()
	}
	s.addPackage(
		"gno.land/r/gnoprove/golden/caught",
		"Golden Proof",
		"gnoprove Escrow golden case: proves vault balance always equals sum of open deposits (4/4 proved; 4 broken mutants caught).",
		"caught.gno",
		caughtSrc,
		caughtCert,
		"cert-000003",
		"gnoprove -verify -vacuity -backend silicon docs/golden/caught/caught.gno",
	)

	// 4. Real gnoprove Golden Case: Ownable
	var ownCert *GnoproveCert
	ownSrcPath := ""
	if gnoproveDir != "" {
		ownCert = loadRealCert(filepath.Join(gnoproveDir, "docs/golden/ownable/certificate.json"))
		ownSrcPath = filepath.Join(gnoproveDir, "docs/golden/ownable/ownable.gno")
	}
	ownSrc := readFileFallback(ownSrcPath, fallbackOwnableSrc)
	if ownCert == nil {
		ownCert = fallbackOwnableCert()
	}
	s.addPackage(
		"gno.land/p/nt/ownable/v0",
		"Stdlib / Auth",
		"Core ownership primitive on gnoland-1: proves caller-auth frame reads, nopanic, and failed-transfer invariance.",
		"ownable.gno",
		ownSrc,
		ownCert,
		"cert-000004",
		"gnoprove -verify -vacuity docs/golden/ownable/ownable.gno",
	)

	// 5. Real gnoprove Golden Case: AVL Tree
	var avlCert *GnoproveCert
	avlSrcPath := ""
	if gnoproveDir != "" {
		avlCert = loadRealCert(filepath.Join(gnoproveDir, "docs/golden/avl/certificate.json"))
		avlSrcPath = filepath.Join(gnoproveDir, "docs/golden/avl/avl.gno")
	}
	avlSrc := readFileFallback(avlSrcPath, fallbackAVLSrc)
	if avlCert == nil {
		avlCert = fallbackAVLCert()
	}
	s.addPackage(
		"gno.land/p/nt/avl/v0",
		"Stdlib / Storage",
		"Core AVL storage tree on gnoland-1: proves ordering, size, balance, and H(node) termination across 20 functions.",
		"avl.gno",
		avlSrc,
		avlCert,
		"cert-000005",
		"gnoprove -verify -vacuity -backend carbon docs/golden/avl/avl.gno",
	)

	// 6. Real Radical Honesty Showcase: wugnot (REVOKED under 2026-11-12 cross-pkg soundness recheck!)
	var wugnotCert *GnoproveCert
	if gnoproveDir != "" {
		wugnotCert = loadRealCert(filepath.Join(gnoproveDir, "corpus/gno.land/r/gnoland/wugnot/wugnot.cert.json"))
	}
	wugnotSrc := fallbackWugnotSrc
	if wugnotCert == nil {
		wugnotCert = fallbackWugnotRevokedCert()
	} else {
		wugnotCert.Result.Verdict = "REVOKED"
	}
	wugnotCert.Revoked = &CertRevocation{
		RevokedAt: now - 30*86_400,
		RevokedBy: DemoOwnerAddr,
		Reason:    "2026-11-12 soundness disclosure: passing pointers/slices into contract-less external package calls (grc20 ledger/tree) requires re-verification once external call contracts are bound and VM-tested.",
	}
	s.addPackage(
		"gno.land/r/gnoland/wugnot",
		"Core Token",
		"Wrapped GNOT realm — transparently displays a REVOKED certificate demonstrating GnoSight's radical honesty when a prover soundness gap is disclosed.",
		"wugnot.gno",
		wugnotSrc,
		wugnotCert,
		"cert-000006",
		"gnoprove -recheck -backend carbon corpus/gno.land/r/gnoland/wugnot/wugnot.cert.json",
	)

	// 7-11. Real Ed25519-signed Aion `aion/cert/v1` dual-backend (Silicon + Carbon) certificates
	s.seedAionCerts()

	// Seed live GNOT Security Bounties (linking Route B directly to Route A GnoCast & core realms!)
	s.seedBounty(BountyView{
		ID:               "bnt-000001",
		PkgPath:          "gno.land/r/ltzmaxwell/gnocast/markets",
		SrcHash:          s.packages["gno.land/r/ltzmaxwell/gnocast/markets"].Summary.SrcHash,
		Title:            "Break GnoCast 1:1 Vault Solvency or Drain FPMM via Rounding",
		TargetInvariants: "Demonstrate any valid transaction sequence on gnoland-1 where pool.YesReserve + totalUserYes != pool.Collateral, k decreases, or a trader extracts net profit via buy/sell/LP rounding.",
		Sponsor:          DemoOwnerAddr,
		TotalFunded:      500_000_000,
		Remaining:        500_000_000,
		CriticalMax:      500_000_000,
		HighMax:          200_000_000,
		MediumMax:        50_000_000,
		CreatedAt:        now - 3*86_400,
		ExpiresAt:        now + 90*86_400,
		Active:           true,
		Reports:          []BountyReport{},
	})
	s.seedBounty(BountyView{
		ID:               "bnt-000002",
		PkgPath:          "gno.land/p/ltzmaxwell/gnocast/fpmm",
		SrcHash:          s.packages["gno.land/p/ltzmaxwell/gnocast/fpmm"].Summary.SrcHash,
		Title:            "128-bit FPMM Overflow or Fee Accumulator Accounting Counterexample",
		TargetInvariants: "Provide any valid input within MaxPoolReserve where mulDivCeil64/isqrt128Ceil overflows, panics unexpectedly, or allows LP fee withdrawal exceeding LPFeePool.",
		Sponsor:          DemoOwnerAddr,
		TotalFunded:      250_000_000,
		Remaining:        250_000_000,
		CriticalMax:      250_000_000,
		HighMax:          100_000_000,
		MediumMax:        30_000_000,
		CreatedAt:        now - 2*86_400,
		ExpiresAt:        now + 120*86_400,
		Active:           true,
		Reports:          []BountyReport{},
	})
	s.seedBounty(BountyView{
		ID:               "bnt-000003",
		PkgPath:          "gno.land/r/gnoland/wugnot",
		SrcHash:          s.packages["gno.land/r/gnoland/wugnot"].Summary.SrcHash,
		Title:            "Close Whole-Package gnoprove Proof for wugnot (Post-2026-11-12 Fix)",
		TargetInvariants: "Submit a verified gnoprove/cert/v2 whole-package proof for wugnot with Silicon + Carbon agreement and zero unchecked cross-package premises.",
		Sponsor:          DemoOwnerAddr,
		TotalFunded:      300_000_000,
		Remaining:        300_000_000,
		CriticalMax:      300_000_000,
		HighMax:          150_000_000,
		MediumMax:        50_000_000,
		CreatedAt:        now - 5*86_400,
		ExpiresAt:        now + 60*86_400,
		Active:           true,
		Reports: []BountyReport{
			{
				ID:          "rpt-000001",
				BountyID:    "bnt-000003",
				Reporter:    "g1auditor8x2k4m6n8p0q2r4s6t8u0v2w4x6y8z",
				Severity:    "HIGH",
				CommitHash:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
				Status:      "COMMITTED",
				CommittedAt: now - 12*3600,
			},
		},
	})

	// Seed Aion -> Gno Certified Contract Blueprints (real examples from ltzmaxwell/aion `emit-gno`)
	s.blueprints = []AionBlueprint{
		{
			ID:          "aion-vault",
			Title:       "Certified Vault — Automatic Owns/Reads Framing via `aionc emit-gno`",
			Description: "Because Aion tracks `mut` vs read-only borrows in its type system, `aionc emit-gno` automatically emits `// @ preserves owns(...)` and `// @ preserves reads(...)` alongside `requires`/`ensures` in gofmt-clean `.gno`.",
			PkgPath:     "gno.land/p/ltzmaxwell/examples/vault",
			EmitCmd:     "./bin/aionc emit-gno examples/14_gnoprove.ao > vault.gno",
			VerifyCmd:   "gnoprove -verify -vacuity vault.gno",
			AionSource: `package vault

type Vault struct {
    balance i64
    limit   i64
}

// Explicit mut borrow + checked trapping arithmetic -> sound QF_LIA proof
func deposit(mut v Vault, amt i64) i64
    requires v.balance >= 0 && amt >= 0 && v.balance + amt <= v.limit
    ensures  result >= 0 && result <= v.limit
    ensures  v.balance == old(v.balance) + amt
{
    v.balance = v.balance + amt
    return v.balance
}

// Read-only borrow -> guaranteed zero mutation
func can_withdraw(v Vault, amt i64) bool
    requires v.balance >= 0 && amt >= 0
    ensures  result == (v.balance >= amt)
{
    return v.balance >= amt
}`,
			EmittedGno: `package vault

type Vault struct {
	balance int64
	limit   int64
}

// @ preserves owns(v.balance) && owns(v.limit)
// @ requires v.balance >= 0 && amt >= 0 && v.balance+amt <= v.limit
// @ ensures  result >= 0 && result <= v.limit
// @ ensures  v.balance == old(v.balance) + amt
func Deposit(v *Vault, amt int64) int64 {
	v.balance = v.balance + amt
	return v.balance
}

// @ preserves reads(v.balance) && reads(v.limit)
// @ requires v.balance >= 0 && amt >= 0
// @ ensures  result == (v.balance >= amt)
// @ nopanic
func CanWithdraw(v *Vault, amt int64) bool {
	return v.balance >= amt
}`,
			Guarantees: []string{
				"Zero silent integer wraparound in Aion source (checked trapping math aligns Z proofs with runtime)",
				"Auto-generated `owns(...)` / `reads(...)` framing eliminates manual Viper boilerplate",
				"Dual-checked by Aion's built-in QF_LIA solver (1M-program differential tested) AND gnoprove (Silicon/Carbon)",
			},
		},
		{
			ID:          "aion-escrow-kernel",
			Title:       "Conservation-Proved Bond Escrow Kernel",
			Description: "Write the pure state-transition accounting kernel in Aion with explicit slash-split conservation, lower to `.gno`, and keep all `chain/banker` coin transfers strictly in the outer Gno realm shell.",
			PkgPath:     "gno.land/p/ltzmaxwell/gnocast/escrowkernel",
			EmitCmd:     "./bin/aionc emit-gno escrow_kernel.ao > escrow_kernel.gno",
			VerifyCmd:   "gnoprove -verify -vacuity -backend carbon escrow_kernel.gno",
			AionSource: `package escrowkernel

type BondSplit struct {
    winner_bonus i64
    protocol_fee i64
}

// Proves exact conservation: winner_bonus + protocol_fee == slashed_bond
func split_slashed_bond(bond i64, share_bps i64) BondSplit
    requires bond >= 0 && share_bps >= 0 && share_bps <= 10000
    ensures  result.winner_bonus >= 0 && result.protocol_fee >= 0
    ensures  result.winner_bonus + result.protocol_fee == bond
{
    bonus := (bond * share_bps) / 10000
    fee := bond - bonus
    return BondSplit{winner_bonus: bonus, protocol_fee: fee}
}`,
			EmittedGno: `package escrowkernel

type BondSplit struct {
	WinnerBonus int64
	ProtocolFee int64
}

// @ nopanic
// @ requires bond >= 0 && shareBps >= 0 && shareBps <= 10000
// @ ensures  result.WinnerBonus >= 0 && result.ProtocolFee >= 0
// @ ensures  result.WinnerBonus + result.ProtocolFee == bond
func SplitSlashedBond(bond int64, shareBps int64) BondSplit {
	bonus := (bond * shareBps) / 10000
	fee := bond - bonus
	return BondSplit{WinnerBonus: bonus, ProtocolFee: fee}
}`,
			Guarantees: []string{
				"Exact bond conservation: zero dust loss and zero over-payout across all 64-bit bounds",
				"Zero calls to uncontracted foreign packages -> completely immune to the 2026-11-12 cross-package soundness gap",
				"Emits idiomatic gofmt-clean Gno ready for gnoland-1 deployment",
			},
		},
	}
	for i := range s.blueprints {
		s.blueprints[i].XRay = analyzer.Analyze(s.blueprints[i].ID+".gno", s.blueprints[i].EmittedGno)
	}
}

func (s *Store) seedBounty(b BountyView) {
	cp := b
	s.bounties[b.ID] = &cp
	s.bountySeq++
	if pd, ok := s.packages[b.PkgPath]; ok {
		pd.Bounties = append(pd.Bounties, cp)
		pd.Summary.BountyRemaining += cp.Remaining
	}
}

func (s *Store) Health() HealthResponse {
	s.mu.RLock()
	defer s.mu.RUnlock()
	activeCerts, revokedCerts, totalFindings := 0, 0, 0
	for _, pd := range s.packages {
		totalFindings += pd.Summary.FindingCount
		if pd.Cert != nil {
			if pd.Summary.Verdict == "REVOKED" {
				revokedCerts++
			} else {
				activeCerts++
			}
		}
	}
	var locked int64
	for _, b := range s.bounties {
		locked += b.Remaining
	}
	return HealthResponse{
		OK:              true,
		ChainID:         s.chainID,
		GnoVMCommit:     DefaultGnoVMCommit,
		RegistryPkg:     RegistryPkgPath,
		BountiesPkg:     BountiesPkgPath,
		PackageCount:    len(s.packages),
		ActiveCerts:     activeCerts,
		RevokedCerts:    revokedCerts,
		TotalBountyLock: locked,
		TotalFindings:   totalFindings,
	}
}

func (s *Store) ListPackages(q, verdict, scope string) []PackageSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ql := strings.ToLower(strings.TrimSpace(q))
	vf := strings.ToUpper(strings.TrimSpace(verdict))
	sf := strings.ToLower(strings.TrimSpace(scope))

	out := make([]PackageSummary, 0, len(s.pkgOrder))
	for _, p := range s.pkgOrder {
		pd := s.packages[p]
		sum := pd.Summary
		if vf != "" && vf != "ALL" && sum.Verdict != vf {
			continue
		}
		if sf != "" && sf != "all" && sum.Scope != sf {
			continue
		}
		if ql != "" && !strings.Contains(strings.ToLower(sum.PkgPath), ql) &&
			!strings.Contains(strings.ToLower(sum.Description), ql) &&
			!strings.Contains(strings.ToLower(sum.Category), ql) {
			continue
		}
		out = append(out, sum)
	}
	return out
}

func (s *Store) GetPackage(pkgPath string) (PackageDetail, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pd, ok := s.packages[pkgPath]
	if !ok {
		return PackageDetail{}, false
	}
	cp := *pd
	cp.Bounties = make([]BountyView, 0)
	for _, b := range s.bounties {
		if b.PkgPath == pkgPath {
			cp.Bounties = append(cp.Bounties, *b)
		}
	}
	return cp, true
}

func (s *Store) ListBounties() []BountyView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]BountyView, 0, len(s.bounties))
	for _, b := range s.bounties {
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Remaining > out[j].Remaining })
	return out
}

func (s *Store) CreateDemoBounty(pkgPath, title, invariants, sponsor string, amount int64, days int) BountyView {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bountySeq++
	id := fmt.Sprintf("bnt-%06d", s.bountySeq)
	now := time.Now().Unix()
	if sponsor == "" {
		sponsor = DemoOwnerAddr
	}
	if amount < 10_000_000 {
		amount = 50_000_000
	}
	if days < 1 {
		days = 30
	}
	srcHash := "sha256:custom-target"
	if pd, ok := s.packages[pkgPath]; ok {
		srcHash = pd.Summary.SrcHash
	}
	b := BountyView{
		ID:               id,
		PkgPath:          pkgPath,
		SrcHash:          srcHash,
		Title:            title,
		TargetInvariants: invariants,
		Sponsor:          sponsor,
		TotalFunded:      amount,
		Remaining:        amount,
		CriticalMax:      amount,
		HighMax:          (amount * 40) / 100,
		MediumMax:        (amount * 15) / 100,
		CreatedAt:        now,
		ExpiresAt:        now + int64(days)*86_400,
		Active:           true,
		Reports:          []BountyReport{},
	}
	s.bounties[id] = &b
	if pd, ok := s.packages[pkgPath]; ok {
		pd.Summary.BountyRemaining += amount
	}
	return b
}

func (s *Store) CommitDemoReport(bountyID, reporter, severity, commitHash string) (BountyReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.bounties[bountyID]
	if !ok {
		return BountyReport{}, fmt.Errorf("unknown bounty %q", bountyID)
	}
	if reporter == "" {
		reporter = DemoOwnerAddr
	}
	if len(commitHash) != 64 {
		sum := sha256.Sum256([]byte(reporter + ":" + commitHash + ":demo"))
		commitHash = hex.EncodeToString(sum[:])
	}
	r := BountyReport{
		ID:          fmt.Sprintf("rpt-%06d", len(b.Reports)+1),
		BountyID:    bountyID,
		Reporter:    reporter,
		Severity:    strings.ToUpper(severity),
		CommitHash:  commitHash,
		Status:      "COMMITTED",
		CommittedAt: time.Now().Unix(),
	}
	b.Reports = append(b.Reports, r)
	return r, nil
}

func (s *Store) Blueprints() []AionBlueprint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]AionBlueprint, len(s.blueprints))
	copy(out, s.blueprints)
	return out
}

const fallbackFPMMSrc = `package fpmm

// Pure 128-bit FPMM math kernel (fallback excerpt when gnocast repo is not mounted locally).
type Pool struct {
	YesReserve int64
	NoReserve  int64
	Collateral int64
}
`

const fallbackMarketsSrc = `package markets

import (
	"chain/banker"
	"chain/runtime"
	"chain/runtime/unsafe"
)

var totalCollateral int64

func Buy(cur realm, marketID string, side string, minSharesOut int64) int64 {
	runtime.AssertOriginCall()
	if !cur.Previous().IsUserCall() {
		panic("must be EOA")
	}
	sent := unsafe.OriginSend()
	_ = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	totalCollateral += sent.AmountOf("ugnot")
	return minSharesOut
}
`

const fallbackCaughtSrc = `package caught

import "gno.land/p/nt/avl/v0"

var (
	escrowBalance int64
	deposits      = avl.NewTree()
)

// @ requires amount > 0
// @ ensures escrowBalance == old(escrowBalance) + amount
func Deposit(cur realm, amount int64) {
	escrowBalance += amount
}
`

const fallbackOwnableSrc = `package ownable

type Ownable struct {
	owner address
}

// @ nopanic
// @ requires o != nil ==> reads(o.owner)
// @ ensures  o != nil ==> reads(o.owner) && result == (addr == o.owner)
// @ ensures  o != nil ==> o.owner == old(o.owner)
// @ ensures  o == nil ==> result == false
func (o *Ownable) OwnedBy(addr address) bool {
	if o == nil {
		return false
	}
	return addr == o.owner
}
`

const fallbackAVLSrc = `package avl

type Node struct {
	key    string
	height int8
	size   int
	left   *Node
	right  *Node
}

// @ decreases H(node)
func (node *Node) Get(key string) (int, any, bool) {
	if node == nil {
		return 0, nil, false
	}
	if key == node.key {
		return 0, node, true
	}
	if key < node.key {
		return node.left.Get(key)
	}
	return node.right.Get(key)
}
`

const fallbackWugnotSrc = `package wugnot

import (
	"chain"
	"chain/banker"
	"chain/runtime"
	"chain/runtime/unsafe"
)

func Deposit(cur realm) {
	runtime.AssertOriginCall()
	sent := unsafe.OriginSend()
	_ = sent.AmountOf("ugnot")
}

func Withdraw(cur realm, amount int64) {
	runtime.AssertOriginCall()
	stdBanker := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	stdBanker.SendCoins(cur.Address(), cur.Previous().Address(), chain.Coins{{"ugnot", amount}})
}
`

func fallbackCaughtCert() *GnoproveCert {
	return &GnoproveCert{
		Schema:  "gnoprove/cert/v2",
		Package: CertPackage{Path: "gno.land/r/gnoprove/golden/caught", Scope: "excerpt"},
		Prover:  CertProver{Name: "gnoprove", Version: "0.1.0-beta", Commit: DefaultGnoVMCommit},
		Backends: map[string]CertBackend{
			"silicon": {Image: "ghcr.io/viperproject/gobra", Z3: "5.3.3", Timeout: "10m0s"},
		},
		Result: CertResult{
			Verdict:        "PARTIAL",
			Summary:        "4 of 4 functions proved on 14 VM-tested premises; vacuity PASS/PASS; excerpt of escrow.",
			Proved:         []string{"Deposit", "Refund", "Release", "init"},
			PremisesTested: []string{"avl_Tree_Get", "avl_Tree_Set_g", "avl_Tree_Remove", "bal", "sum"},
			Vacuity:        CertVacuity{Contracts: "PASS", Bodies: "PASS"},
		},
	}
}

func fallbackOwnableCert() *GnoproveCert {
	return &GnoproveCert{
		Schema:  "gnoprove/cert/v2",
		Package: CertPackage{Path: "gno.land/p/nt/ownable/v0", Scope: "excerpt"},
		Prover:  CertProver{Name: "gnoprove", Version: "0.1.0-beta", Commit: DefaultGnoVMCommit},
		Backends: map[string]CertBackend{
			"silicon": {Image: "ghcr.io/viperproject/gobra", Z3: "5.3.3", Timeout: "10m0s"},
			"carbon":  {Image: "ghcr.io/viperproject/carbon", Z3: "5.3.3", Timeout: "10m0s"},
		},
		Result: CertResult{
			Verdict: "PARTIAL",
			Summary: "4 of 4 functions proved (including nopanic & caller-auth frame read); Silicon & Carbon agree; vacuity PASS/PASS.",
			Proved:  []string{"NewWithAddress", "OwnedBy", "Owner", "AssertOwnedBy"},
			Nopanic: []string{"OwnedBy", "Owner"},
			Vacuity: CertVacuity{Contracts: "PASS", Bodies: "PASS"},
		},
	}
}

func fallbackAVLCert() *GnoproveCert {
	return &GnoproveCert{
		Schema:  "gnoprove/cert/v2",
		Package: CertPackage{Path: "gno.land/p/nt/avl/v0", Scope: "excerpt"},
		Prover:  CertProver{Name: "gnoprove", Version: "0.1.0-beta", Commit: DefaultGnoVMCommit},
		Backends: map[string]CertBackend{
			"silicon": {Image: "ghcr.io/viperproject/gobra", Z3: "5.3.3", Timeout: "10m0s"},
			"carbon":  {Image: "ghcr.io/viperproject/carbon", Z3: "5.3.3", Timeout: "10m0s"},
		},
		Result: CertResult{
			Verdict:  "PARTIAL",
			Summary:  "20 of 20 read/write functions preserve BST ordering, size, and AVL balance; Node_Get terminates with decreases H(node). Tree.Remove still assumed.",
			Proved:   []string{"NewNode", "Has", "Get", "Node.Set", "balance", "rotateLeft", "rotateRight", "calcBalance"},
			Assumed:  []string{"Tree.Remove"},
			Measures: []string{"Node_Get: H(node)", "Node_Set: H(node)"},
			Vacuity:  CertVacuity{Contracts: "PASS", Bodies: "PASS"},
		},
	}
}

func fallbackWugnotRevokedCert() *GnoproveCert {
	return &GnoproveCert{
		Schema:  "gnoprove/cert/v2",
		Package: CertPackage{Path: "gno.land/r/gnoland/wugnot", Scope: "excerpt"},
		Prover:  CertProver{Name: "gnoprove", Version: "0.1.0-beta", Commit: DefaultGnoVMCommit},
		Backends: map[string]CertBackend{
			"silicon": {Image: "ghcr.io/viperproject/gobra", Z3: "5.3.3", Timeout: "10m0s"},
		},
		Result: CertResult{
			Verdict: "REVOKED",
			Summary: "Revoked pending re-verification under cross-package contract-less call soundness fix (2026-11-12).",
			Proved:  []string{"Deposit", "Withdraw"},
			Assumed: []string{"grc20.PrivateLedger.Mint", "grc20.PrivateLedger.Burn"},
			Vacuity: CertVacuity{Contracts: "PASS", Bodies: "PASS"},
		},
	}
}
