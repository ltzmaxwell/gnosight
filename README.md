# GnoSight

**GnoVM IR X-Ray, Honest Formal-Proof Registry, Aion → Gno Certified Lab, and Native GNOT Bug Bounty Escrows on `gno.land`.**

> *"A verification record that drops the premises is a sticker, not evidence."*

GnoSight is a native `gno.land` (`gnoland-1`) security and formal-verification workspace built under the `ltzmaxwell` namespace. It brings together four tightly integrated layers — without requiring a separate L1 chain and without ever overclaiming prover soundness:

1. **On-Chain Honest Proof Registry (`gno.land/r/ltzmaxwell/gnosight/registry`)**
   - Immutable attestation ledger matching `gnoprove/cert/v2` and `aion/cert/v1` schemas.
   - Binds every certificate to exact `srcHash` + `gnovm_commit` + dual SMT backends (`silicon` / `carbon`) + `proved` / `assumed` / `premises` / `premisesTested` / `refused` / `vacuity` counts.
   - **Enforces Radical Honesty in contract logic**: any `scope: "excerpt"` certificate or certificate with unchecked premises/refusals claiming `PROVED` is automatically downgraded to `PARTIAL`.
   - Isolates curated proofs in `byPkgTrusted` (grief-proof against untrusted submissions) and exports `TrustedPaths()` / `:trusted` directly formatted for `gnoweb -trusted-paths`.
   - Supports transparent `RevokeCertificate(certID, reason)` when a prover soundness gap invalidates prior proofs (e.g., foreign package mutation rechecks).

2. **Native GNOT Security & Counterexample Bounty Escrows (`gno.land/r/ltzmaxwell/gnosight/bounties`)**
   - Sponsors lock real `ugnot` escrow tied to a target `pkgPath` and `srcHash`.
   - Whitehats submit front-run-proof SHA-256 commitments (`sha256(reporter + ":" + payload + ":" + salt)`) computed locally in their browser via WebCrypto before revealing exploits or formal counterexamples.
   - **Anti-rug guarantees**: sponsors cannot withdraw before expiry or while any committed/revealed/disputed report remains open (`OpenReports > 0`). Admin `Pause` never blocks payouts, reveals, or expired withdrawals.

3. **Zero-Dependency Static GnoVM IR X-Ray & Security Scanner (`server/`)**
   - Pure Go `go/parser` + `go/ast` static analyzer (**zero hosted code execution**).
   - Projects 5 toggleable GnoVM overlays onto any `.gno` file:
     - **Persisted State** (package-level persisted trees, pointers, maps, slices, values)
     - **Closure Captures** (`<~var>` free variables captured across closure boundaries)
     - **Crossing & Banker** (`cur realm` crossing entrypoints, `banker.NewBanker`, `OriginSend`)
     - **`gnoprove` Specs** (`// @ requires`, `ensures`, `nopanic`, `decreases`, `invariant`, `preserves`)
     - **Static Security Findings (`GNO-001..GNO-011`)**: `GNO-001` persisted banker, `GNO-002` unguarded `OriginSend`/`OriginCaller`, `GNO-003` missing `IsUserCall()`, `GNO-004` branch-aware CEI state mutation after `SendCoins`, `GNO-005` loop `append` gas amplification `#6613`, `GNO-006` missing `cur.IsCurrent()`, `GNO-007` unsanitized `Render()` Markdown, `GNO-008` `strings.Repeat` subtraction panic, `GNO-009` exported GRC20/GRC721 capability, `GNO-010` unguarded non-payable coin trap, and `GNO-011` unsupported `ufmt` verbs & `cur`/`cap` shadowing.

4. **Industrial Web Workbench (`web/`)**
   - **Trust Ledger (`/`)** — Filter packages by verdict (`PROVED` / `PARTIAL` / `REVOKED`), scope (`package` / `excerpt`), proof metrics, findings, and attached GNOT bounties.
   - **Package X-Ray Inspector (`/pkg`)** — Authority version stamp (`srcHash` + `GnoVM commit`), interactive 5-layer code viewer, honest Premise & Assumption Ledger (separating unchecked vs VM-tested premises), transparent Revocation banner, and 1-click Commit-Reveal drawer.
   - **Bounty Arena (`/bounties`)** — Browse escrows, lock new GNOT bounties via Adena (`/vm.m_call`) or Demo Mode, and submit sealed commitments.
   - **Live X-Ray Lab (`/xray`)** — Paste any `.gno` contract or pick presets to run instant static IR projection and security scanning.
   - **Aion → Gno Certified Lab (`/aion-bridge`)** — Inspect side-by-side `.ao` source (linear capabilities, `owns`/`reads` effects) and emitted `.gno` with preserved `// @` verification clauses.

---

## Architecture

```text
gnosight/
├── contracts/examples/gno.land/r/ltzmaxwell/gnosight/
│   ├── registry/       # Honest proof attestation + revocation realm
│   └── bounties/       # Native ugnot commit-reveal counterexample escrow realm
├── server/             # Zero-dependency Go static AST/IR X-Ray engine + REST/SPA server
├── web/                # React 19 + TypeScript + Tailwind v4 + Adena wallet + WebCrypto SHA-256
├── scripts/
│   ├── test-contracts.sh    # Offline GnoVM test runner (real gno test -v)
│   ├── deploy-contracts.sh  # gnokey maketx addpkg deployment (supports DRY_RUN=1)
│   └── dev.sh               # Local full-stack dev launcher
├── Makefile
└── SECURITY.md
```

---

## Quick Start

### 1. Run All Tests (Real GnoVM + Go Race Detector)

```bash
make test
```

### 2. Build Production Binary + Static Web Bundle

```bash
make build
```

### 3. Preview Locally (Single Binary Serving API + Production UI)

```bash
./bin/gnosight-server \
  --static ./web/dist \
  --addr 127.0.0.1:8888 \
  --gnoprove-dir ../gnoprove-public \
  --gnocast-dir ../gnocast \
  --aion-certs-dir /tmp/aion-gnosight-bundles
```

Then open **http://127.0.0.1:8888** in your browser. Out of the box, GnoSight ships with 5 real dual-backend (`viper-silicon` + `viper-carbon`) Ed25519-signed `aion/cert/v1` proof bundles (`clearing` + `custody/{ledger,audit,policy,vault}`) independently verified via `crypto/ed25519` at load time, plus a live `POST /api/certs/verify-aion` verification endpoint.

### 4. Deploy Native Realms to `gnoland-1`

Dry-run first to inspect exact `gnokey maketx addpkg` commands:

```bash
DRY_RUN=1 KEY_NAME=maxwell ./scripts/deploy-contracts.sh
```

Broadcast to mainnet when ready:

```bash
CHAIN_ID=gnoland-1 REMOTE=https://rpc.gno.land:443 KEY_NAME=maxwell ./scripts/deploy-contracts.sh
```

---

## Related Ecosystem Projects

- [`ltzmaxwell/gnocast`](https://github.com/ltzmaxwell/gnocast) — Native `gno.land` constant-product prediction market inspected live inside GnoSight.
- `gnoprove` — SMT/Viper-based formal verifier for Gno (`gnoprove/cert/v2`).
- [`ltzmaxwell/aion`](https://github.com/ltzmaxwell/aion) — Capability-isolated, zero-GC verified systems language exporting dual-backend Ed25519-signed `aion/cert/v1` certificates via `aionc cert export-gnosight` and annotated `.gno` via `aionc emit-gno`.
