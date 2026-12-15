package store

import "github.com/ltzmaxwell/gnosight/server/internal/analyzer"

// GnoproveCert mirrors ltzmaxwell/gnoprove's `gnoprove/cert/v2` and ltzmaxwell/aion's `aion/cert/v1` schema.
type GnoproveCert struct {
	Schema      string                 `json:"schema"`
	Package     CertPackage            `json:"package"`
	Prover      CertProver             `json:"prover"`
	Backend     CertBackend            `json:"backend"`
	Backends    map[string]CertBackend `json:"backends,omitempty"`
	Result      CertResult             `json:"result"`
	Revoked     *CertRevocation        `json:"revoked,omitempty"`
	Attestation *CertAttestation       `json:"attestation,omitempty"`
}

// CertAttestation carries Ed25519 cryptographic attestation emitted by `aionc cert export-gnosight`.
// GnoSight independently verifies `Signature` over `SignedPayload` via `ed25519.Verify` rather than trusting `Verified`.
type CertAttestation struct {
	CertHash      string `json:"cert_hash"`
	SignerPubKey  string `json:"signer_pubkey,omitempty"`
	Signature     string `json:"signature,omitempty"`
	SignedPayload string `json:"signed_payload,omitempty"`
	Verified      bool   `json:"verified"`
}

type CertPackage struct {
	Path     string     `json:"path"`
	Source   []string   `json:"source,omitempty"`
	Scope    string     `json:"scope"` // "package" | "excerpt"
	SrcHash  string     `json:"srcHash"`
	Files    []CertFile `json:"files,omitempty"`
	Coverage string     `json:"coverage,omitempty"`
}

type CertFile struct {
	Name  string `json:"name"`
	Hash  string `json:"hash"`
	Lines int    `json:"lines"`
}

type CertProver struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Commit  string   `json:"commit"`
	Args    []string `json:"args,omitempty"`
}

type CertBackend struct {
	Image   string `json:"image"`
	Z3      string `json:"z3"`
	Timeout string `json:"timeout"`
}

type CertRequire struct {
	Func   string `json:"func"`
	Clause string `json:"clause"`
}

type CertVacuity struct {
	Contracts string   `json:"contracts"`
	Bodies    string   `json:"bodies"`
	Vacuous   []string `json:"vacuous,omitempty"`
	Unread    []string `json:"unread,omitempty"`
}

type CertResult struct {
	Verdict        string        `json:"verdict"` // PROVED | PARTIAL | REFUSED | REVOKED
	Summary        string        `json:"summary"`
	Proved         []string      `json:"proved"`
	Assumed        []string      `json:"assumed"`
	NotCovered     []string      `json:"notCovered"`
	Premises       []string      `json:"premises"`
	PremisesTested []string      `json:"premisesTested"`
	Reads          []string      `json:"reads"`
	Reentrancy     []string      `json:"reentrancy"`
	Measures       []string      `json:"measures"`
	Invariants     []string      `json:"invariants"`
	Requires       []CertRequire `json:"requires"`
	Nopanic        []string      `json:"nopanic"`
	Callbacks      []string      `json:"callbacks"`
	Refused        []string      `json:"refused"`
	Vacuity        CertVacuity   `json:"vacuity"`
}

type CertRevocation struct {
	RevokedAt int64  `json:"revoked_at"`
	RevokedBy string `json:"revoked_by"`
	Reason    string `json:"reason"`
}

type BountyReport struct {
	ID          string `json:"id"`
	BountyID    string `json:"bounty_id"`
	Reporter    string `json:"reporter"`
	Severity    string `json:"severity"`
	CommitHash  string `json:"commit_hash"`
	Payload     string `json:"payload,omitempty"`
	Status      string `json:"status"`
	CommittedAt int64  `json:"committed_at"`
	Payout      int64  `json:"payout,omitempty"`
	Note        string `json:"note,omitempty"`
}

type BountyView struct {
	ID               string         `json:"id"`
	PkgPath          string         `json:"pkg_path"`
	SrcHash          string         `json:"src_hash"`
	Title            string         `json:"title"`
	TargetInvariants string         `json:"target_invariants"`
	Sponsor          string         `json:"sponsor"`
	TotalFunded      int64          `json:"total_funded"`
	Remaining        int64          `json:"remaining"`
	PaidOut          int64          `json:"paid_out"`
	CriticalMax      int64          `json:"critical_max"`
	HighMax          int64          `json:"high_max"`
	MediumMax        int64          `json:"medium_max"`
	CreatedAt        int64          `json:"created_at"`
	ExpiresAt        int64          `json:"expires_at"`
	Active           bool           `json:"active"`
	Reports          []BountyReport `json:"reports"`
}

type PackageSummary struct {
	PkgPath             string   `json:"pkg_path"`
	Category            string   `json:"category"`
	Description         string   `json:"description"`
	SrcHash             string   `json:"src_hash"`
	GnoVMCommit         string   `json:"gnovm_commit"`
	ChainVersionMatch   bool     `json:"chain_version_match"`
	Scope               string   `json:"scope"`
	Verdict             string   `json:"verdict"`
	Prover              string   `json:"prover"`
	Backends            []string `json:"backends"`
	ProvedCount         int      `json:"proved_count"`
	PremisesCount       int      `json:"premises_count"`
	PremisesTestedCount int      `json:"premises_tested_count"`
	RefusedCount        int      `json:"refused_count"`
	FindingCount        int      `json:"finding_count"`
	CriticalFindings    int      `json:"critical_findings"`
	BountyRemaining     int64    `json:"bounty_remaining"`
	AttestedOnChain     bool     `json:"attested_on_chain"`
	AttestationVerified bool     `json:"attestation_verified"`
	CertSchema          string   `json:"cert_schema,omitempty"`
	CertID              string   `json:"cert_id,omitempty"`
}

type PackageDetail struct {
	Summary    PackageSummary      `json:"summary"`
	SourceFile string              `json:"source_file"`
	SourceCode string              `json:"source_code"`
	XRay       analyzer.XRayReport `json:"xray"`
	Cert       *GnoproveCert       `json:"cert,omitempty"`
	Bounties   []BountyView        `json:"bounties"`
	RecheckCmd string              `json:"recheck_cmd"`
}

type AionBlueprint struct {
	ID          string              `json:"id"`
	Title       string              `json:"title"`
	Description string              `json:"description"`
	PkgPath     string              `json:"pkg_path"`
	AionSource  string              `json:"aion_source"`
	EmittedGno  string              `json:"emitted_gno"`
	EmitCmd     string              `json:"emit_cmd"`
	VerifyCmd   string              `json:"verify_cmd"`
	XRay        analyzer.XRayReport `json:"xray"`
	Guarantees  []string            `json:"guarantees"`
}

type HealthResponse struct {
	OK              bool   `json:"ok"`
	ChainID         string `json:"chain_id"`
	GnoVMCommit     string `json:"gnovm_commit"`
	RegistryPkg     string `json:"registry_pkg"`
	BountiesPkg     string `json:"bounties_pkg"`
	PackageCount    int    `json:"package_count"`
	ActiveCerts     int    `json:"active_certs"`
	RevokedCerts    int    `json:"revoked_certs"`
	TotalBountyLock int64  `json:"total_bounty_lock"`
	TotalFindings   int    `json:"total_findings"`
}
