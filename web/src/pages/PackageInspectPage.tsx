import { useState } from 'react'
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Coins,
  Cpu,
  FileWarning,
  Lock,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Terminal,
} from 'lucide-react'
import {
  CopyButton,
  ScopeBadge,
  SeverityBadge,
  VerdictBadge,
} from '../components/Badges'
import { XRayCodeViewer } from '../components/XRayCodeViewer'
import {
  formatDaysRemaining,
  formatGnot,
  formatShortAddr,
  formatShortHash,
  formatUnixDate,
} from '../lib/format'
import type { BountyView, PackageDetail } from '../lib/types'

interface PackageInspectPageProps {
  detail: PackageDetail | null
  loading: boolean
  error: string | null
  onBack: () => void
  onCommitBounty: (bounty: BountyView) => void
}

type InspectorTab = 'proved' | 'premises' | 'refused' | 'invariants' | 'xray'

export function PackageInspectPage({
  detail,
  loading,
  error,
  onBack,
  onCommitBounty,
}: PackageInspectPageProps) {
  const [activeTab, setActiveTab] = useState<InspectorTab>('premises')
  const [focusLine, setFocusLine] = useState<number | null>(null)

  if (loading) {
    return (
      <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-12 text-center text-sm text-slate-400">
        Loading package source, static GnoVM IR X-Ray projection, and proof certificate…
      </div>
    )
  }

  if (error || !detail) {
    return (
      <div className="space-y-4">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-white"
        >
          <ArrowLeft className="h-4 w-4" /> Back to Trust Ledger
        </button>
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-6 text-sm text-rose-200">
          {error || 'Package not found.'}
        </div>
      </div>
    )
  }

  const { summary, cert, xray, bounties } = detail
  const isRevoked = summary.verdict.toUpperCase() === 'REVOKED' || Boolean(cert?.revoked)
  const isExcerpt = summary.scope.toLowerCase() !== 'package'

  const testedPremises = cert?.result.premisesTested ?? []
  const testedSet = new Set(testedPremises)
  const uncheckedPremises = (cert?.result.premises ?? []).filter(
    (p) => !testedSet.has(p),
  )

  const jumpToLine = (line: number) => {
    setFocusLine(null)
    setTimeout(() => setFocusLine(line), 20)
  }

  return (
    <div className="space-y-5">
      {/* Top Breadcrumb + Title */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 transition hover:text-cyan-300"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Trust Ledger
          </button>
          <div className="mt-2 flex flex-wrap items-center gap-2.5">
            <h1 className="font-mono text-xl font-bold text-white">
              {summary.pkg_path}
            </h1>
            <VerdictBadge verdict={summary.verdict} size="md" />
            <ScopeBadge scope={summary.scope} />
            {cert?.attestation && (
              cert.attestation.verified ? (
                <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/45 bg-emerald-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-300">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Ed25519 Verified
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/45 bg-rose-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-rose-300">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Ed25519 Unverified
                </span>
              )
            )}
          </div>
          <p className="mt-1.5 max-w-3xl text-xs leading-relaxed text-slate-400">
            {summary.description}
          </p>
        </div>

        {bounties.length > 0 && (
          <button
            type="button"
            onClick={() => onCommitBounty(bounties[0])}
            className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-500 px-4 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:brightness-110"
          >
            <Lock className="h-4 w-4" />
            Commit Counterexample ({formatGnot(bounties[0].remaining, 0)})
          </button>
        )}
      </div>

      {/* Authority Version Stamp Banner (per notes/gnoweb-ir-viewer.md) */}
      <div className="rounded-xl border border-slate-800/90 bg-[#0b101b] p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 font-mono text-[11px]">
            <div className="flex items-center gap-1.5">
              <Cpu className="h-3.5 w-3.5 text-cyan-400" />
              <span className="text-slate-500">srcHash:</span>
              <span className="text-slate-100" title={summary.src_hash}>
                {formatShortHash(summary.src_hash, 14)}
              </span>
            </div>
            <div>
              <span className="text-slate-500">GnoVM:</span>{' '}
              <span className="text-slate-200">{summary.gnovm_commit}</span>
            </div>
            <div className="flex items-center gap-1">
              {summary.chain_version_match ? (
                <>
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                  <span className="text-emerald-300">On-Chain Hash Match</span>
                </>
              ) : (
                <>
                  <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
                  <span className="text-amber-300">Local Preview / Unmatched</span>
                </>
              )}
            </div>
            {cert && (
              <div>
                <span className="text-slate-500">Schema:</span>{' '}
                <span className="text-cyan-300">{cert.schema}</span>
              </div>
            )}
            {summary.cert_id && (
              <div>
                <span className="text-slate-500">On-Chain Cert:</span>{' '}
                <span className="text-slate-200">{summary.cert_id}</span>
              </div>
            )}
          </div>

          <CopyButton text={detail.recheck_cmd} label="Copy Recheck CLI" />
        </div>

        <div className="mt-2.5 flex items-center gap-2 rounded-lg border border-slate-800/80 bg-[#070a12] px-3 py-1.5 font-mono text-[11px] text-slate-300">
          <Terminal className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
          <span className="truncate">{detail.recheck_cmd}</span>
        </div>
      </div>

      {/* Radical Honesty Alert Banners */}
      {isRevoked && cert?.revoked && (
        <div className="rounded-xl border-2 border-rose-500/60 bg-rose-950/35 p-4 shadow-lg shadow-rose-950/30">
          <div className="flex items-start gap-3">
            <ShieldOff className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-bold text-rose-200">
                  CERTIFICATE REVOKED — DO NOT RELY ON PRIOR PROOF
                </span>
                <span className="rounded bg-rose-500/20 px-2 py-0.5 font-mono text-[10px] text-rose-200">
                  {formatUnixDate(cert.revoked.revoked_at)}
                </span>
              </div>
              <p className="text-xs leading-relaxed text-rose-100/90">
                {cert.revoked.reason}
              </p>
              <p className="font-mono text-[11px] text-rose-300/80">
                Revoked by: {cert.revoked.revoked_by}
              </p>
            </div>
          </div>
        </div>
      )}

      {isExcerpt && !isRevoked && (
        <div className="rounded-xl border border-amber-500/45 bg-amber-500/10 p-3.5 text-xs text-amber-100">
          <div className="flex items-start gap-2.5">
            <FileWarning className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <div>
              <span className="font-semibold text-amber-200">
                Excerpt Scope Disclosure:
              </span>{' '}
              This certificate covers only an extracted subset of functions (<code>scope:excerpt</code>). GnoSight&apos;s on-chain registry automatically downgrades excerpt claims from <code>PROVED</code> to <code>PARTIAL</code> so excerpts can never masquerade as full-package verification.
            </div>
          </div>
        </div>
      )}

      {/* Main Two-Column Workspace */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Left: Interactive 5-Layer GnoVM IR X-Ray Viewer */}
        <div className="xl:col-span-7">
          <XRayCodeViewer
            sourceCode={detail.source_code}
            fileName={detail.source_file}
            xray={xray}
            focusLine={focusLine}
          />
        </div>

        {/* Right: Honest Proof & Assumption Ledger + Attached Bounties */}
        <div className="space-y-5 xl:col-span-5">
          {/* Proof Ledger Card */}
          <div className="overflow-hidden rounded-xl border border-slate-800/90 bg-[#0b101b]">
            <div className="border-b border-slate-800 bg-[#0e1422] px-4 py-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-bold text-white">
                  Honest Proof &amp; Assumption Ledger
                </h2>
                {cert && (
                  <span className="font-mono text-[11px] text-slate-400">
                    {cert.prover.name} {cert.prover.version}
                  </span>
                )}
              </div>
              {cert?.result.summary && (
                <p className="mt-1 text-xs text-slate-400">
                  {cert.result.summary}
                </p>
              )}

              {/* Inspector Sub-Tabs */}
              <div className="mt-3 flex flex-wrap gap-1">
                {(
                  [
                    {
                      id: 'premises',
                      label: `Premises (${
                        uncheckedPremises.length + testedPremises.length
                      })`,
                    },
                    {
                      id: 'proved',
                      label: `Proved (${cert?.result.proved?.length ?? 0})`,
                    },
                    {
                      id: 'refused',
                      label: `Refused (${
                        (cert?.result.refused?.length ?? 0) +
                        (cert?.result.assumed?.length ?? 0)
                      })`,
                    },
                    {
                      id: 'invariants',
                      label: `Specs & Backends`,
                    },
                    {
                      id: 'xray',
                      label: `Static X-Ray (${xray.findings?.length ?? 0})`,
                    },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveTab(tab.id)}
                    className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
                      activeTab === tab.id
                        ? 'bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40'
                        : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="xray-scroll max-h-[460px] overflow-y-auto p-4 text-xs">
              {activeTab === 'premises' && (
                <div className="space-y-4">
                  <div>
                    <div className="mb-2 flex items-center justify-between">
                      <span className="font-semibold text-amber-300">
                        Unchecked Premises ({uncheckedPremises.length})
                      </span>
                      <span className="text-[10px] uppercase tracking-wider text-slate-500">
                        Assumed by prover — must audit
                      </span>
                    </div>
                    {uncheckedPremises.length === 0 ? (
                      <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 px-3 py-2 text-emerald-300">
                        Zero unchecked premises recorded.
                      </div>
                    ) : (
                      <ul className="space-y-1.5">
                        {uncheckedPremises.map((p, i) => (
                          <li
                            key={i}
                            className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 font-mono text-[11px] text-amber-100"
                          >
                            {p}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div>
                    <div className="mb-2 flex items-center justify-between">
                      <span className="font-semibold text-cyan-300">
                        GnoVM-Tested Premises ({testedPremises.length})
                      </span>
                      <span className="text-[10px] uppercase tracking-wider text-slate-500">
                        Corroborated via VM tests
                      </span>
                    </div>
                    {testedPremises.length === 0 ? (
                      <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-slate-500">
                        No premises corroborated by GnoVM differential tests yet.
                      </div>
                    ) : (
                      <ul className="space-y-1.5">
                        {testedPremises.map((p, i) => (
                          <li
                            key={i}
                            className="flex items-start gap-2 rounded-lg border border-cyan-500/25 bg-cyan-500/10 px-3 py-2 font-mono text-[11px] text-cyan-100"
                          >
                            <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cyan-400" />
                            <span>{p}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              )}

              {activeTab === 'proved' && (
                <div className="space-y-4">
                  <div>
                    <div className="mb-2 font-semibold text-emerald-300">
                      Proved Functions ({cert?.result.proved?.length ?? 0})
                    </div>
                    {!cert?.result.proved?.length ? (
                      <div className="text-slate-500">None recorded.</div>
                    ) : (
                      <div className="flex flex-wrap gap-1.5">
                        {cert.result.proved.map((fn) => (
                          <span
                            key={fn}
                            className="inline-flex items-center gap-1 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2 py-1 font-mono text-[11px] text-emerald-200"
                          >
                            <ShieldCheck className="h-3 w-3" />
                            {fn}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  {(cert?.result.nopanic?.length ?? 0) > 0 && (
                    <div>
                      <div className="mb-1.5 font-semibold text-slate-300">
                        No-Panic Proofs
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {cert!.result.nopanic.map((fn) => (
                          <span
                            key={fn}
                            className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-200"
                          >
                            {fn}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {(cert?.result.reentrancy?.length ?? 0) > 0 && (
                    <div>
                      <div className="mb-1.5 font-semibold text-slate-300">
                        Reentrancy / CEI Checks
                      </div>
                      <ul className="space-y-1 font-mono text-[11px] text-slate-300">
                        {cert!.result.reentrancy.map((r, i) => (
                          <li
                            key={i}
                            className="rounded border border-slate-800 bg-slate-950/70 px-2.5 py-1.5"
                          >
                            {r}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'refused' && (
                <div className="space-y-4">
                  <div>
                    <div className="mb-2 font-semibold text-orange-300">
                      Refused by Prover ({cert?.result.refused?.length ?? 0})
                    </div>
                    {!cert?.result.refused?.length ? (
                      <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-slate-500">
                        No explicit refusals in this certificate.
                      </div>
                    ) : (
                      <ul className="space-y-1.5">
                        {cert.result.refused.map((r, i) => (
                          <li
                            key={i}
                            className="rounded-lg border border-orange-500/35 bg-orange-500/10 px-3 py-2 font-mono text-[11px] text-orange-200"
                          >
                            {r}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div>
                    <div className="mb-2 font-semibold text-slate-300">
                      Assumed / Not Covered (
                      {(cert?.result.assumed?.length ?? 0) +
                        (cert?.result.notCovered?.length ?? 0)}
                      )
                    </div>
                    {!(cert?.result.assumed?.length || cert?.result.notCovered?.length) ? (
                      <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-slate-500">
                        No assumed or uncovered functions listed.
                      </div>
                    ) : (
                      <div className="space-y-1.5 font-mono text-[11px]">
                        {(cert?.result.assumed ?? []).map((a, i) => (
                          <div
                            key={`a-${i}`}
                            className="rounded border border-amber-500/25 bg-amber-500/5 px-2.5 py-1.5 text-amber-200"
                          >
                            assumed: {a}
                          </div>
                        ))}
                        {(cert?.result.notCovered ?? []).map((n, i) => (
                          <div
                            key={`n-${i}`}
                            className="rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-slate-400"
                          >
                            notCovered: {n}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {activeTab === 'invariants' && cert && (
                <div className="space-y-4">
                  <div className="grid grid-cols-2 gap-2">
                    <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
                      <div className="text-[10px] uppercase text-slate-500">
                        Vacuity (Contracts)
                      </div>
                      <div className="mt-0.5 font-mono font-semibold text-emerald-300">
                        {cert.result.vacuity?.contracts || 'not-run'}
                      </div>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
                      <div className="text-[10px] uppercase text-slate-500">
                        Vacuity (Bodies)
                      </div>
                      <div className="mt-0.5 font-mono font-semibold text-cyan-300">
                        {cert.result.vacuity?.bodies || 'not-run'}
                      </div>
                    </div>
                  </div>

                  {cert.result.invariants?.length > 0 && (
                    <div>
                      <div className="mb-1.5 font-semibold text-emerald-300">
                        Loop &amp; State Invariants
                      </div>
                      <ul className="space-y-1 font-mono text-[11px] text-slate-200">
                        {cert.result.invariants.map((inv, i) => (
                          <li
                            key={i}
                            className="rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5"
                          >
                            {inv}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {cert.result.requires?.length > 0 && (
                    <div>
                      <div className="mb-1.5 font-semibold text-slate-300">
                        Preconditions (`// @ requires`)
                      </div>
                      <ul className="space-y-1 font-mono text-[11px]">
                        {cert.result.requires.map((rq, i) => (
                          <li
                            key={i}
                            className="rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-slate-300"
                          >
                            <span className="text-cyan-300">{rq.func}:</span>{' '}
                            {rq.clause}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div>
                    <div className="mb-1.5 font-semibold text-slate-300">
                      SMT Verification Backends
                    </div>
                    <div className="space-y-1.5 font-mono text-[11px]">
                      {cert.backends && Object.keys(cert.backends).length > 0 ? (
                        Object.entries(cert.backends).map(([name, bk]) => (
                          <div
                            key={name}
                            className="rounded border border-slate-800 bg-slate-950 px-2.5 py-2"
                          >
                            <div className="font-bold uppercase text-cyan-300">
                              {name}
                            </div>
                            <div className="text-slate-400">
                              image: {bk.image} · z3: {bk.z3} · timeout: {bk.timeout}
                            </div>
                          </div>
                        ))
                      ) : (
                        <div className="rounded border border-slate-800 bg-slate-950 px-2.5 py-2 text-slate-400">
                          image: {cert.backend.image} · z3: {cert.backend.z3} ·
                          timeout: {cert.backend.timeout}
                        </div>
                      )}
                    </div>
                  </div>

                  {cert.attestation && (
                    <div>
                      <div className="mb-1.5 flex items-center justify-between font-semibold text-slate-300">
                        <span>Cryptographic Attestation (Ed25519)</span>
                        <span
                          className={`rounded px-2 py-0.5 font-mono text-[10px] ${
                            cert.attestation.verified
                              ? 'border border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                              : 'border border-rose-500/40 bg-rose-500/15 text-rose-300'
                          }`}
                        >
                          {cert.attestation.verified ? 'VERIFIED' : 'UNVERIFIED'}
                        </span>
                      </div>
                      <div className="space-y-1 rounded border border-slate-800 bg-slate-950 px-2.5 py-2 font-mono text-[11px] text-slate-400">
                        <div>
                          <span className="text-slate-500">cert_hash:</span>{' '}
                          <span className="text-slate-200" title={cert.attestation.cert_hash}>
                            {formatShortHash(cert.attestation.cert_hash, 18)}
                          </span>
                        </div>
                        {cert.attestation.signer_pubkey && (
                          <div>
                            <span className="text-slate-500">signer_pubkey:</span>{' '}
                            <span className="text-cyan-300" title={cert.attestation.signer_pubkey}>
                              {formatShortHash(cert.attestation.signer_pubkey, 18)}
                            </span>
                          </div>
                        )}
                        {cert.attestation.signature && (
                          <div>
                            <span className="text-slate-500">signature:</span>{' '}
                            <span className="text-slate-300" title={cert.attestation.signature}>
                              {formatShortHash(cert.attestation.signature, 18)}
                            </span>
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'xray' && (
                <div className="space-y-4">
                  <div>
                    <div className="mb-2 font-semibold text-rose-300">
                      Static Security Findings ({xray.findings?.length ?? 0})
                    </div>
                    {!xray.findings?.length ? (
                      <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-emerald-300">
                        Zero static GnoVM security findings (GNO-001..GNO-005 passed).
                      </div>
                    ) : (
                      <div className="space-y-2">
                        {xray.findings.map((f, i) => (
                          <button
                            key={i}
                            type="button"
                            onClick={() => jumpToLine(f.line)}
                            className="w-full rounded-lg border border-rose-500/35 bg-rose-950/25 p-2.5 text-left transition hover:border-rose-400"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-1.5">
                                <SeverityBadge severity={f.severity} />
                                <span className="font-mono font-bold text-rose-200">
                                  {f.rule_id}
                                </span>
                              </div>
                              <span className="font-mono text-[10px] text-cyan-300">
                                Jump L{f.line} →
                              </span>
                            </div>
                            <div className="mt-1 font-semibold text-white">
                              {f.title}
                            </div>
                            <p className="mt-0.5 text-[11px] text-slate-400">
                              {f.detail}
                            </p>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>

                  <div>
                    <div className="mb-1.5 font-semibold text-amber-300">
                      Persisted Package State ({xray.persisted_vars?.length ?? 0})
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {(xray.persisted_vars ?? []).map((pv) => (
                        <button
                          key={`${pv.name}-${pv.line}`}
                          type="button"
                          onClick={() => jumpToLine(pv.line)}
                          className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 font-mono text-[11px] text-amber-200 hover:border-amber-400"
                        >
                          L{pv.line} {pv.name}: {pv.kind}
                        </button>
                      ))}
                    </div>
                  </div>

                  {(xray.closure_captures?.length ?? 0) > 0 && (
                    <div>
                      <div className="mb-1.5 font-semibold text-violet-300">
                        Closure Captures (`&lt;~var&gt;`) (
                        {xray.closure_captures.length})
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {xray.closure_captures.map((cc, i) => (
                          <button
                            key={i}
                            type="button"
                            onClick={() => jumpToLine(cc.line)}
                            className="rounded border border-violet-500/35 bg-violet-500/10 px-2 py-1 font-mono text-[11px] text-violet-200 hover:border-violet-400"
                          >
                            L{cc.line} &lt;~{cc.var_name}&gt;
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Attached GNOT Bounties Card */}
          <div className="rounded-xl border border-slate-800/90 bg-[#0b101b] p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Coins className="h-4 w-4 text-emerald-400" />
                <h3 className="text-sm font-bold text-white">
                  Attached GNOT Security Bounties ({bounties.length})
                </h3>
              </div>
            </div>

            {bounties.length === 0 ? (
              <p className="mt-2 text-xs text-slate-500">
                No active GNOT bounty escrow attached to this package yet. Sponsors can lock one in the Bounty Arena.
              </p>
            ) : (
              <div className="mt-3 space-y-3">
                {bounties.map((b) => (
                  <div
                    key={b.id}
                    className="rounded-lg border border-cyan-500/25 bg-slate-950/75 p-3.5"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <span className="font-mono text-[11px] text-cyan-400">
                          {b.id}
                        </span>
                        <h4 className="text-xs font-bold text-white">
                          {b.title}
                        </h4>
                      </div>
                      <span className="shrink-0 rounded-md border border-emerald-500/35 bg-emerald-500/15 px-2 py-0.5 font-mono text-xs font-bold text-emerald-300">
                        {formatGnot(b.remaining, 0)}
                      </span>
                    </div>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">
                      {b.target_invariants}
                    </p>
                    <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
                      <span className="font-mono">
                        Sponsor {formatShortAddr(b.sponsor)} ·{' '}
                        {formatDaysRemaining(b.expires_at)} · {b.reports.length}{' '}
                        report{b.reports.length === 1 ? '' : 's'}
                      </span>
                      <button
                        type="button"
                        onClick={() => onCommitBounty(b)}
                        className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 font-semibold text-cyan-200 hover:bg-cyan-500/25"
                      >
                        <ShieldAlert className="h-3 w-3" />
                        Commit Sealed Report
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
