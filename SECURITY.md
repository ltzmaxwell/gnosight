# Security Model & Verification Boundaries

GnoSight is designed around **defense in depth** and **radical honesty about formal-verification limits**.

## 1. What `gnoprove` Certificates Do and Do NOT Guarantee

A `gnoprove/cert/v2` certificate is machine-checkable evidence relative to its explicitly stated scope, premises, prover version, and GnoVM commit — **never** a blanket guarantee that a contract is "100% unhackable":

- **Scope Boundary (`package` vs `excerpt`)**: Excerpt proofs analyze only isolated functions. `gno.land/r/ltzmaxwell/gnosight/registry` enforces at registration time that any `excerpt` certificate or certificate with `premisesCount > 0`, `assumedCount > 0`, or `refusedCount > 0` is downgraded from `PROVED` to `PARTIAL`.
- **Unchecked Premises vs VM-Tested Premises**: Every prover relies on modeling assumptions (e.g., stdlib behavior, gas semantics, foreign package mutability). GnoSight displays unchecked premises prominently alongside VM-tested premises (`premisesTested`) and never hides them behind a green checkmark.
- **Transparent Revocation**: When a soundness gap is discovered in the verifier or target VM (such as the 2026-11-12 foreign package mutation gap affecting contract-less cross-package calls), certificates are revoked on-chain via `RevokeCertificate(certID, reason)` and permanently marked `REVOKED` with the full disclosure reason.

## 2. Zero Hosted Execution (`server/internal/analyzer`)

The GnoSight HTTP server (`/api/analyze` and package inspection) **never compiles, executes, or evaluates untrusted `.gno` code**.

- Analysis uses Go's standard-library `go/parser` and `go/ast` strictly as a read-only syntax tree walker with transitive helper propagation and branch-aware CEI ordering.
- Enforces 11 GnoVM static security rules (`GNO-001..GNO-011`):
  - `GNO-001`: Persisted `banker.Banker` in package state (CRITICAL)
  - `GNO-002`: `unsafe.OriginSend()` / `OriginCaller()` without `runtime.AssertOriginCall()` (CRITICAL/HIGH)
  - `GNO-003`: `OriginSend()` without explicit `cur.Previous().IsUserCall()` guard (HIGH)
  - `GNO-004`: State mutation after `SendCoins` — branch-aware Checks-Effects-Interactions violation (HIGH)
  - `GNO-005`: Loop `append()` subject to GnoVM slice-growth gas amplification `#6613` (MEDIUM)
  - `GNO-006`: Exported crossing entrypoint missing `cur.IsCurrent()` validation (HIGH)
  - `GNO-007`: Unsanitized `Render()` Markdown interpolation without `p/nt/markdown/sanitize/v0` (HIGH)
  - `GNO-008`: Unclamped subtraction in `strings.Repeat(..., N - len(...))` negative-count panic risk (MEDIUM)
  - `GNO-009`: Exported mutable GRC20/GRC721 token or `PrivateLedger` variable exposing direct Mint/Burn (HIGH)
  - `GNO-010`: Non-payable crossing function in a coin-handling realm missing an attached-coin guard (MEDIUM)
  - `GNO-011`: GnoVM portability traps — unsupported `ufmt` width/precision/float verbs (`%06d`, `%.2f`, etc.) and `cur`/`cap` shadowing (MEDIUM)
- Request payloads are bounded to `256 KiB` (`http.MaxBytesReader`).
- Authority version stamps (`srcHash` + `gnovm_commit`) explicitly indicate whether an analyzed source matches an on-chain attested hash.

## 3. On-Chain Realm Security Invariants

### `gno.land/r/ltzmaxwell/gnosight/registry`
- **Realm Handle & Session-Key Hardening**: Every crossing function validates `cur.IsCurrent()` and refuses accidentally attached coins (`assertNoCoins(cur)`). Admin and revocation entrypoints (`AddTrustedAttester`, `RemoveTrustedAttester`, `TransferOwnership`, `RevokeCertificate`) reject session keys via `runtime.GetSessionInfo()`.
- **Curated Index Isolation (Anti-Griefing)**: Curated certificates are indexed separately in `byPkgTrusted`, ensuring untrusted third-party submissions can never overwrite or grief `IsFullPackageProved()` or `TrustedPaths()`.
- **`gnoweb -trusted-paths` Interchange**: `TrustedPaths()` and `Render("trusted")` emit newline-separated cleared package paths directly compatible with `gnoweb -trusted-paths`.
- **Sanitized gnoweb Output**: All untrusted certificate metadata and 404 paths in `Render()` are sanitized via `gno.land/p/nt/markdown/sanitize/v0`.
- Certificates are append-only immutable records (`certs`, `byPkgAll`).
- Only the original `Attester` or registry admin may call `RevokeCertificate`.
- `IsFullPackageProved(pkgPath, expectedSrcHash)` returns `true` **only** when the latest curated certificate in `byPkgTrusted` is non-revoked, `Verdict == PROVED`, `Scope == package`, `SrcHash == expectedSrcHash`, `RefusedCount == 0`, `PremisesCount == 0`, `AssumedCount == 0`, and signed by a `trustedAttester`.

### `gno.land/r/ltzmaxwell/gnosight/bounties`
- **Realm Handle, Session-Key & Non-Payable Guards**: Every crossing function validates `cur.IsCurrent()`. Non-payable user calls strictly refuse attached coins (`assertNoCoins(cur)`). Admin and escrow-resolution calls (`Pause`, `Unpause`, `AddArbiter`, `ApprovePayout`, `RejectReport`, `WithdrawExpired`) reject session keys via `runtime.GetSessionInfo()`.
- **No Persisted Banker**: `banker.Banker` is never stored in package state; `banker.NewBanker(banker.BankerTypeRealmSend, cur)` is minted locally right before `SendCoins`.
- **Origin Call Discipline**: Payable entrypoints (`CreateBounty`, `TopUpBounty`) enforce `runtime.AssertOriginCall()` directly in the exported crossing function and verify `cur.Previous().IsUserCall()` before reading `unsafe.OriginSend()`.
- **Checks-Effects-Interactions (CEI)**: All escrow accounting (`b.Remaining`, `b.PaidOut`, `b.OpenReports`, `totalEscrow`, `r.Status`) is updated strictly before calling `bk.SendCoins`.
- **Front-Run-Proof Commit-Reveal**: Researchers hash `reporter + ":" + payload + ":" + salt` locally in the browser using WebCrypto SHA-256 and submit only a strict 64-character lowercase hex digest via `CommitReport`. Plaintext disclosure happens only on `RevealReport`, verified against `ComputeCommitHash`.
- **Single-Dispute Anti-Griefing (`DisputedOnce`)**: Each report may be escalated to the Security Arbiter Council at most once (with a bounded 1..512 byte reason), preventing malicious reporters from looping `DisputeRejection` after an arbiter rejection to trap sponsor funds indefinitely.
- **Sanitized gnoweb Output**: All untrusted bounty titles, target scopes, and 404 paths in `Render()` are sanitized via `gno.land/p/nt/markdown/sanitize/v0`.
- **Anti-Rug Escrow Protection**:
  - Sponsors cannot withdraw funds before `ExpiresAt`.
  - Sponsors cannot withdraw funds even after `ExpiresAt` while `b.OpenReports > 0` (any `COMMITTED`, `REVEALED`, or `DISPUTED` report blocks withdrawal).
  - Admin `Pause` halts only new deposits (`CreateBounty`, `TopUpBounty`) and **never** blocks `RevealReport`, `ApprovePayout`, `DisputeRejection`, or `WithdrawExpired`.
