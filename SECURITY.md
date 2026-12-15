# Security Model & Verification Boundaries

GnoSight is designed around **defense in depth** and **radical honesty about formal-verification limits**.

## 1. What `gnoprove` Certificates Do and Do NOT Guarantee

A `gnoprove/cert/v2` certificate is machine-checkable evidence relative to its explicitly stated scope, premises, prover version, and GnoVM commit — **never** a blanket guarantee that a contract is "100% unhackable":

- **Scope Boundary (`package` vs `excerpt`)**: Excerpt proofs analyze only isolated functions. `gno.land/r/ltzmaxwell/gnosight/registry` enforces at registration time that any `excerpt` certificate or certificate with `premisesCount > 0`, `assumedCount > 0`, or `refusedCount > 0` is downgraded from `PROVED` to `PARTIAL`.
- **Unchecked Premises vs VM-Tested Premises**: Every prover relies on modeling assumptions (e.g., stdlib behavior, gas semantics, foreign package mutability). GnoSight displays unchecked premises prominently alongside VM-tested premises (`premisesTested`) and never hides them behind a green checkmark.
- **Transparent Revocation**: When a soundness gap is discovered in the verifier or target VM (such as the 2026-11-12 foreign package mutation gap affecting contract-less cross-package calls), certificates are revoked on-chain via `RevokeCertificate(certID, reason)` and permanently marked `REVOKED` with the full disclosure reason.

## 2. Zero Hosted Execution (`server/internal/analyzer`)

The GnoSight HTTP server (`/api/analyze` and package inspection) **never compiles, executes, or evaluates untrusted `.gno` code**.

- Analysis uses Go's standard-library `go/parser` and `go/ast` strictly as a read-only syntax tree walker.
- Request payloads are bounded to `256 KiB` (`http.MaxBytesReader`).
- Authority version stamps (`srcHash` + `gnovm_commit`) explicitly indicate whether an analyzed source matches an on-chain attested hash.

## 3. On-Chain Realm Security Invariants

### `gno.land/r/ltzmaxwell/gnosight/registry`
- Certificates are append-only immutable records (`certs`, `byPkgAll`).
- Only the original `Attester` or registry admin may call `RevokeCertificate`.
- `IsFullPackageProved(pkgPath, expectedSrcHash)` returns `true` **only** when the latest certificate is non-revoked, `Verdict == PROVED`, `Scope == package`, `SrcHash == expectedSrcHash`, `RefusedCount == 0`, `PremisesCount == 0`, `AssumedCount == 0`, and signed by a `trustedAttester`.

### `gno.land/r/ltzmaxwell/gnosight/bounties`
- **No Persisted Banker**: `banker.Banker` is never stored in package state; `banker.NewBanker(banker.BankerTypeRealmSend, cur)` is minted locally right before `SendCoins`.
- **Origin Call Discipline**: Payable entrypoints (`CreateBounty`, `TopUpBounty`) enforce `runtime.AssertOriginCall()` directly in the exported crossing function and verify `cur.Previous().IsUserCall()` before reading `unsafe.OriginSend()`.
- **Checks-Effects-Interactions (CEI)**: All escrow accounting (`b.Remaining`, `b.PaidOut`, `b.OpenReports`, `totalEscrow`, `r.Status`) is updated strictly before calling `bk.SendCoins`.
- **Front-Run-Proof Commit-Reveal**: Researchers hash `reporter + ":" + payload + ":" + salt` locally in the browser using WebCrypto SHA-256 and submit only the 64-hex digest via `CommitReport`. Plaintext disclosure happens only on `RevealReport`, verified against `ComputeCommitHash`.
- **Anti-Rug Escrow Protection**:
  - Sponsors cannot withdraw funds before `ExpiresAt`.
  - Sponsors cannot withdraw funds even after `ExpiresAt` while `b.OpenReports > 0` (any `COMMITTED`, `REVEALED`, or `DISPUTED` report blocks withdrawal).
  - Admin `Pause` halts only new deposits (`CreateBounty`, `TopUpBounty`) and **never** blocks `RevealReport`, `ApprovePayout`, `DisputeRejection`, or `WithdrawExpired`.
