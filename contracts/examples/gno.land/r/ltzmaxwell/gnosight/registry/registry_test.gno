package registry

import (
	"chain"
	"strings"
	"testing"

	"gno.land/p/nt/testutils/v0"
	"gno.land/p/nt/uassert/v0"
)

var (
	auditor  = testutils.TestAddress("auditor")
	stranger = testutils.TestAddress("stranger")
)

func TestHonestScopeEnforcementAndRevocation(cur realm, t *testing.T) {
	// 1. Excerpt attempting to claim PROVED must be automatically downgraded to PARTIAL!
	testing.SetRealm(testing.NewUserRealm(DefaultOwnerAddr))
	testing.SetOriginSend(chain.Coins{})
	id1 := RegisterCertificate(
		cross(cur),
		"gnoprove/cert/v2",
		"gno.land/r/gnoland/wugnot",
		"sha256:aaa111",
		"excerpt",
		"PROVED",
		"gnoprove",
		"0.1.0-beta",
		"5a51b55f4",
		"silicon,carbon",
		4, 0, 0, 14, 0,
		"PASS/PASS",
		"https://github.com/ltzmaxwell/gnoprove/blob/main/corpus/wugnot.cert.json",
		"sha256:cert111",
		"4 of 4 excerpt functions proved on 14 VM-tested premises",
	)
	gotID, verdict, scope, srcHash, trusted := LatestForPackage("gno.land/r/gnoland/wugnot")
	uassert.Equal(t, id1, gotID)
	uassert.Equal(t, VerdictPartial, verdict) // downgraded honestly!
	uassert.Equal(t, ScopeExcerpt, scope)
	uassert.Equal(t, "sha256:aaa111", srcHash)
	uassert.True(t, trusted)
	uassert.False(t, IsFullPackageProved("gno.land/r/gnoland/wugnot", "sha256:aaa111"))

	// 2. Stranger cannot revoke owner's cert.
	testing.SetRealm(testing.NewUserRealm(stranger))
	uassert.AbortsWithMessage(t, cur, "registry: only attester or admin may revoke certificate", func() {
		RevokeCertificate(cross(cur), id1, "grief")
	})

	// 3. Transparent revocation when soundness gap is discovered.
	testing.SetRealm(testing.NewUserRealm(DefaultOwnerAddr))
	RevokeCertificate(cross(cur), id1, "2026-11-12 cross-package contract-less call soundness gap under recheck")
	_, verdict, _, _, _ = LatestForPackage("gno.land/r/gnoland/wugnot")
	uassert.Equal(t, VerdictRevoked, verdict)
	uassert.True(t, strings.Contains(Render(id1), "REVOKED"))

	// 4. Full-package zero-assumption proof from curated attester passes IsFullPackageProved & TrustedPaths.
	AddTrustedAttester(cross(cur), auditor, "Independent Formal Verifier")
	testing.SetRealm(testing.NewUserRealm(auditor))
	id2 := RegisterCertificate(
		cross(cur),
		"aion/cert/v1",
		"gno.land/p/ltzmaxwell/gnocast/fpmm",
		"sha256:fpmm999",
		"package",
		"PROVED",
		"aionc",
		"0.8.2",
		"5a51b55f4",
		"aion-lia-smt-v2,z3",
		12, 0, 0, 0, 0,
		"PASS/PASS",
		"https://github.com/ltzmaxwell/gnocast/certs/fpmm.cert.json",
		"sha256:cert999",
		"Full-package 128-bit FPMM conservation & monotonicity proof",
	)
	uassert.True(t, IsFullPackageProved("gno.land/p/ltzmaxwell/gnocast/fpmm", "sha256:fpmm999"))
	uassert.False(t, IsFullPackageProved("gno.land/p/ltzmaxwell/gnocast/fpmm", "sha256:different"))
	uassert.Equal(t, "gno.land/p/ltzmaxwell/gnocast/fpmm", TrustedPaths())
	uassert.True(t, strings.Contains(Render("trusted"), "gnoweb -trusted-paths=gno.land/p/ltzmaxwell/gnocast/fpmm"))
	uassert.True(t, strings.Contains(Render(""), id2))

	// 5. Anti-griefing: untrusted stranger registering a REFUSED cert for the same package
	// must NOT overwrite or break IsFullPackageProved or TrustedPaths!
	testing.SetRealm(testing.NewUserRealm(stranger))
	RegisterCertificate(
		cross(cur),
		"gnoprove/cert/v2",
		"gno.land/p/ltzmaxwell/gnocast/fpmm",
		"sha256:bogus",
		"package",
		"REFUSED",
		"troll-prover",
		"0.0.1",
		"deadbeef",
		"none",
		0, 0, 0, 0, 1,
		"NOT_RUN",
		"javascript:alert(1)",
		"sha256:grief",
		"Fake <gno-button>attack</gno-button> [phish](javascript:alert(1))",
	)
	uassert.True(t, IsFullPackageProved("gno.land/p/ltzmaxwell/gnocast/fpmm", "sha256:fpmm999"))
	uassert.Equal(t, "gno.land/p/ltzmaxwell/gnocast/fpmm", TrustedPaths())

	// 6. Revoking the curated certificate immediately removes the package from TrustedPaths.
	testing.SetRealm(testing.NewUserRealm(auditor))
	RevokeCertificate(cross(cur), id2, "superseded by v2 audit")
	uassert.False(t, IsFullPackageProved("gno.land/p/ltzmaxwell/gnocast/fpmm", "sha256:fpmm999"))
	uassert.Equal(t, "", TrustedPaths())
}

func TestRegistryHardeningCoinsAndSanitization(cur realm, t *testing.T) {
	// 1. Non-payable calls reject accidental coins.
	testing.SetRealm(testing.NewUserRealm(DefaultOwnerAddr))
	testing.SetOriginSend(chain.Coins{{Denom: "ugnot", Amount: 1_000}})
	uassert.AbortsWithMessage(t, cur, "registry: non-payable call refuses attached coins", func() {
		AddTrustedAttester(cross(cur), stranger, "ShouldFail")
	})

	// 2. Render sanitizes malicious Markdown, <gno-button>, javascript: URLs, and 404 path injection.
	testing.SetRealm(testing.NewUserRealm(stranger))
	testing.SetOriginSend(chain.Coins{})
	malID := RegisterCertificate(
		cross(cur),
		"gnoprove/cert/v2",
		"gno.land/r/evil/pkg|break",
		"sha256:evil",
		"excerpt",
		"PARTIAL",
		"prover",
		"1.0",
		"abc",
		"z3",
		1, 0, 0, 0, 0,
		"PASS",
		"javascript:alert(1)",
		"sha256:mal",
		"<gno-button>steal</gno-button>\n# Fake Heading\n[phish](https://evil.example)",
	)
	out := Render(malID)
	uassert.False(t, strings.Contains(out, "\n<gno-button>"))
	uassert.True(t, strings.Contains(out, `\<gno`))
	uassert.True(t, strings.Contains(out, `\# Fake Heading`))
	uassert.False(t, strings.Contains(out, "](javascript:alert(1))"))

	notFound := Render("cert/foo`<script>alert(1)</script>`")
	uassert.True(t, strings.Contains(notFound, "``"))
}
