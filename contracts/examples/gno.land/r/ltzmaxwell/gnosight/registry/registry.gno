// Package registry is the on-chain attestation registry for GnoSight, binding
// deployed gno.land package source hashes to honest gnoprove/cert/v2 and aionc
// verification certificates.
//
// Core honesty laws enforced on-chain:
//   - Scope ("package" vs "excerpt") is mandatory and immutable: an excerpt
//     certificate can NEVER report IsFullPackageProved() == true.
//   - Every certificate records its price: proved/assumed/premises/refused counts,
//     prover version, GnoVM commit, solver backends, and vacuity status.
//   - Certificates are never silently deleted: discovered soundness gaps trigger
//     transparent RevokeCertificate with a public reason.
package registry

import (
	"chain"
	"chain/runtime"
	"chain/runtime/unsafe"
	"strconv"
	"strings"
	"time"

	"gno.land/p/nt/avl/v0"
	"gno.land/p/nt/ownable/v0"
	"gno.land/p/nt/ufmt/v0"
)

const (
	DefaultOwnerAddr address = "g1xnv893735y5ef0we0e8w3empa55lnvkfcmn3qs"

	ScopePackage = "package"
	ScopeExcerpt = "excerpt"

	VerdictProved  = "PROVED"
	VerdictPartial = "PARTIAL"
	VerdictRefused = "REFUSED"
	VerdictRevoked = "REVOKED"

	maxPkgPathLen = 160
	maxHashLen    = 128
	maxSummaryLen = 600
	maxURLLen     = 512
	maxReasonLen  = 512
)

// Certificate mirrors the honest gnoprove/cert/v2 and aionc certificate header.
type Certificate struct {
	ID                  string
	Schema              string // e.g. "gnoprove/cert/v2" or "aion/cert/v1"
	PkgPath             string // e.g. "gno.land/p/ltzmaxwell/gnocast/fpmm"
	SrcHash             string // canonical sha256 over package source files
	Scope               string // "package" | "excerpt"
	Verdict             string // "PROVED" | "PARTIAL" | "REFUSED" | "REVOKED"
	ProverName          string // "gnoprove" | "aionc"
	ProverVersion       string
	GnoVMCommit         string
	Backends            string // CSV: e.g. "silicon,carbon" or "aion-lia-smt-v2,z3"
	ProvedCount         int
	AssumedCount        int
	PremisesCount       int // unchecked premises
	PremisesTestedCount int // VM-oracle-tested premises
	RefusedCount        int
	VacuityStatus       string // e.g. "PASS/PASS", "NOT_RUN"
	CertURL             string // public JSON certificate URL (e.g. GitHub / IPFS / API)
	CertHash            string // sha256 of the full JSON certificate artifact
	Summary             string
	Attester            address
	CreatedAt           int64
	Revoked             bool
	RevokedAt           int64
	RevokedBy           address
	RevokedReason       string
}

var (
	owner        = ownable.NewWithAddress(DefaultOwnerAddr)
	certSeq      int64
	certs        = avl.NewTree() // certID ("cert-000001") -> *Certificate
	byPkg        = avl.NewTree() // pkgPath -> latest *Certificate (any attester)
	byPkgTrusted = avl.NewTree() // pkgPath -> latest *Certificate from a curated attester (grief-proof)
	byPkgAll     = avl.NewTree() // pkgPath -> []string (cert IDs, append-only history)

	// Authorized attesters (e.g., CI bots, security auditors, prover maintainers).
	// Anyone may register self-attested certs with Attester recorded transparently,
	// while trustedAttesters and byPkgTrusted isolate curated verifiers from untrusted griefing.
	trustedAttesters = avl.NewTree() // addr string -> string (label)
)

func init() {
	trustedAttesters.Set(DefaultOwnerAddr.String(), "ltzmaxwell / gnoprove maintainer")
}

func formatCertID(seq int64) string {
	s := strconv.FormatInt(seq, 10)
	for len(s) < 6 {
		s = "0" + s
	}
	return "cert-" + s
}

func normalizeScope(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case ScopePackage:
		return ScopePackage
	case ScopeExcerpt:
		return ScopeExcerpt
	default:
		panic("registry: scope must be 'package' or 'excerpt'")
	}
}

func normalizeVerdict(v string) string {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case VerdictProved:
		return VerdictProved
	case VerdictPartial:
		return VerdictPartial
	case VerdictRefused:
		return VerdictRefused
	default:
		panic("registry: verdict must be PROVED, PARTIAL, or REFUSED")
	}
}

func assertCurrent(cur realm) {
	if !cur.IsCurrent() {
		panic("registry: stale or forged realm handle")
	}
}

func assertNotSessionKey() {
	_, _, _, isSession := runtime.GetSessionInfo()
	if isSession {
		panic("registry: session keys cannot perform admin or revocation actions")
	}
}

func assertNoCoins(cur realm) {
	if cur.Previous().IsUserCall() && len(unsafe.OriginSend()) > 0 {
		panic("registry: non-payable call refuses attached coins")
	}
}

// AddTrustedAttester registers a curated verifier address (admin only).
func AddTrustedAttester(cur realm, addr address, label string) {
	assertCurrent(cur)
	assertNotSessionKey()
	assertNoCoins(cur)
	owner.AssertOwnedBy(cur.Previous().Address())
	if !addr.IsValid() {
		panic("registry: invalid address")
	}
	label = strings.TrimSpace(label)
	if label == "" || len(label) > 80 {
		panic("registry: label must be 1..80 bytes")
	}
	trustedAttesters.Set(addr.String(), label)
	chain.Emit("TrustedAttesterAdded", "addr", addr.String(), "label", label)
}

// RemoveTrustedAttester revokes curated verifier status (admin only).
func RemoveTrustedAttester(cur realm, addr address) {
	assertCurrent(cur)
	assertNotSessionKey()
	assertNoCoins(cur)
	owner.AssertOwnedBy(cur.Previous().Address())
	trustedAttesters.Remove(addr.String())
	chain.Emit("TrustedAttesterRemoved", "addr", addr.String())
}

// TransferOwnership transfers admin control (admin only).
func TransferOwnership(cur realm, newOwner address) {
	assertCurrent(cur)
	assertNotSessionKey()
	assertNoCoins(cur)
	if err := owner.TransferOwnership(0, cur, newOwner); err != nil {
		panic(err.Error())
	}
}

// RegisterCertificate publishes an immutable proof/inspection attestation on-chain.
// Enforces honest scope rules: an excerpt certificate with VerdictProved is downgraded
// to VerdictPartial automatically so excerpts can never impersonate full-package proofs.
func RegisterCertificate(
	cur realm,
	schema string,
	pkgPath string,
	srcHash string,
	scope string,
	verdict string,
	proverName string,
	proverVersion string,
	gnovmCommit string,
	backends string,
	provedCount int,
	assumedCount int,
	premisesCount int,
	premisesTestedCount int,
	refusedCount int,
	vacuityStatus string,
	certURL string,
	certHash string,
	summary string,
) string {
	assertCurrent(cur)
	assertNoCoins(cur)
	attester := cur.Previous().Address()
	schema = strings.TrimSpace(schema)
	pkgPath = strings.TrimSpace(pkgPath)
	srcHash = strings.TrimSpace(srcHash)
	proverName = strings.TrimSpace(proverName)
	proverVersion = strings.TrimSpace(proverVersion)
	gnovmCommit = strings.TrimSpace(gnovmCommit)
	backends = strings.TrimSpace(backends)
	vacuityStatus = strings.TrimSpace(vacuityStatus)
	certURL = strings.TrimSpace(certURL)
	certHash = strings.TrimSpace(certHash)
	summary = strings.TrimSpace(summary)

	if schema == "" || len(schema) > 48 {
		panic("registry: invalid schema")
	}
	if pkgPath == "" || len(pkgPath) > maxPkgPathLen || !strings.HasPrefix(pkgPath, "gno.land/") {
		panic("registry: pkgPath must start with gno.land/")
	}
	if srcHash == "" || len(srcHash) > maxHashLen {
		panic("registry: srcHash required")
	}
	if certHash == "" || len(certHash) > maxHashLen {
		panic("registry: certHash required")
	}
	if len(certURL) > maxURLLen {
		panic("registry: certURL too long")
	}
	if len(summary) == 0 || len(summary) > maxSummaryLen {
		panic("registry: summary must be 1..600 bytes")
	}
	if provedCount < 0 || assumedCount < 0 || premisesCount < 0 || premisesTestedCount < 0 || refusedCount < 0 {
		panic("registry: counts must be non-negative")
	}

	normScope := normalizeScope(scope)
	normVerdict := normalizeVerdict(verdict)
	// Enforce radical honesty law: excerpts or certs with unchecked premises/refusals cannot claim PROVED.
	if normVerdict == VerdictProved && (normScope == ScopeExcerpt || refusedCount > 0 || premisesCount > 0 || assumedCount > 0) {
		normVerdict = VerdictPartial
	}

	certSeq++
	id := formatCertID(certSeq)
	now := time.Now().Unix()

	c := &Certificate{
		ID:                  id,
		Schema:              schema,
		PkgPath:             pkgPath,
		SrcHash:             srcHash,
		Scope:               normScope,
		Verdict:             normVerdict,
		ProverName:          proverName,
		ProverVersion:       proverVersion,
		GnoVMCommit:         gnovmCommit,
		Backends:            backends,
		ProvedCount:         provedCount,
		AssumedCount:        assumedCount,
		PremisesCount:       premisesCount,
		PremisesTestedCount: premisesTestedCount,
		RefusedCount:        refusedCount,
		VacuityStatus:       vacuityStatus,
		CertURL:             certURL,
		CertHash:            certHash,
		Summary:             summary,
		Attester:            attester,
		CreatedAt:           now,
	}

	certs.Set(id, c)
	byPkg.Set(pkgPath, c)
	if trustedAttesters.Has(attester.String()) {
		byPkgTrusted.Set(pkgPath, c)
	}

	var history []string
	if v := byPkgAll.Get(pkgPath); v != nil {
		history = v.([]string)
	}
	history = append(history, id)
	byPkgAll.Set(pkgPath, history)

	chain.Emit(
		"CertificateRegistered",
		"cert_id", id,
		"schema", schema,
		"pkg_path", pkgPath,
		"src_hash", srcHash,
		"scope", normScope,
		"verdict", normVerdict,
		"prover", proverName,
		"prover_version", proverVersion,
		"gnovm_commit", gnovmCommit,
		"backends", backends,
		"proved", strconv.Itoa(provedCount),
		"assumed", strconv.Itoa(assumedCount),
		"premises", strconv.Itoa(premisesCount),
		"premises_tested", strconv.Itoa(premisesTestedCount),
		"refused", strconv.Itoa(refusedCount),
		"vacuity", vacuityStatus,
		"cert_url", certURL,
		"cert_hash", certHash,
		"attester", attester.String(),
		"timestamp", strconv.FormatInt(now, 10),
	)
	return id
}

// RevokeCertificate transparently marks an existing certificate REVOKED with a reason
// (for example, when a prover soundness gap invalidates prior proofs).
// Callable by the original attester or the registry admin.
func RevokeCertificate(cur realm, certID string, reason string) {
	assertCurrent(cur)
	assertNotSessionKey()
	assertNoCoins(cur)
	c := mustCert(certID)
	caller := cur.Previous().Address()
	if caller != c.Attester && !owner.OwnedBy(caller) {
		panic("registry: only attester or admin may revoke certificate")
	}
	if c.Revoked {
		panic("registry: certificate already revoked")
	}
	reason = strings.TrimSpace(reason)
	if len(reason) == 0 || len(reason) > maxReasonLen {
		panic("registry: revocation reason must be 1..512 bytes")
	}
	now := time.Now().Unix()
	c.Revoked = true
	c.Verdict = VerdictRevoked
	c.RevokedAt = now
	c.RevokedBy = caller
	c.RevokedReason = reason

	chain.Emit(
		"CertificateRevoked",
		"cert_id", c.ID,
		"pkg_path", c.PkgPath,
		"revoked_by", caller.String(),
		"reason", reason,
		"timestamp", strconv.FormatInt(now, 10),
	)
}

// LatestForPackage returns the latest certificate status for pkgPath.
func LatestForPackage(pkgPath string) (certID, verdict, scope, srcHash string, trusted bool) {
	v := byPkg.Get(pkgPath)
	if v == nil {
		return "", "", "", "", false
	}
	c := v.(*Certificate)
	return c.ID, c.Verdict, c.Scope, c.SrcHash, trustedAttesters.Has(c.Attester.String())
}

// IsFullPackageProved returns true ONLY when a non-revoked, full-package (non-excerpt)
// certificate from a curated trusted attester matches expectedSrcHash with VerdictProved.
// Untrusted third-party submissions can never overwrite or grief a package's trusted proof.
func IsFullPackageProved(pkgPath string, expectedSrcHash string) bool {
	v := byPkgTrusted.Get(pkgPath)
	if v == nil {
		return false
	}
	c := v.(*Certificate)
	return !c.Revoked &&
		c.Scope == ScopePackage &&
		c.Verdict == VerdictProved &&
		c.SrcHash == expectedSrcHash &&
		trustedAttesters.Has(c.Attester.String())
}

// TrustedPaths returns a newline-separated list of all currently cleared packages
// (non-revoked, full-package PROVED, zero unchecked premises/refusals, curated attester)
// formatted directly for gnoweb's `-trusted-paths` interchange flag.
func TrustedPaths() string {
	var b strings.Builder
	first := true
	byPkgTrusted.Iterate("", "", func(key string, val any) bool {
		c := val.(*Certificate)
		if !c.Revoked && c.Scope == ScopePackage && c.Verdict == VerdictProved && trustedAttesters.Has(c.Attester.String()) {
			if !first {
				b.WriteString("\n")
			}
			b.WriteString(key)
			first = false
		}
		return false
	})
	return b.String()
}

// IsTrustedAttester reports whether addr is in the curated verifier set.
func IsTrustedAttester(addr address) bool {
	return trustedAttesters.Has(addr.String())
}

// TotalCertificates returns the total number of registered certificates.
func TotalCertificates() int {
	return certs.Size()
}

func mustCert(id string) *Certificate {
	v := certs.Get(id)
	if v == nil {
		panic(ufmt.Sprintf("registry: unknown certificate %q", id))
	}
	return v.(*Certificate)
}
