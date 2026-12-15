import {
  CheckCircle2,
  Clock,
  Coins,
  ExternalLink,
  Lock,
  ShieldCheck,
  ShieldPlus,
} from 'lucide-react'
import { SeverityBadge } from '../components/Badges'
import {
  formatDaysRemaining,
  formatGnot,
  formatShortAddr,
  formatShortHash,
  formatUnixDate,
  shortPkgName,
} from '../lib/format'
import type { BountyView } from '../lib/types'

interface BountiesPageProps {
  bounties: BountyView[]
  loading: boolean
  onInspectPackage: (pkgPath: string) => void
  onCommitBounty: (bounty: BountyView) => void
  onOpenCreateModal: () => void
}

export function BountiesPage({
  bounties,
  loading,
  onInspectPackage,
  onCommitBounty,
  onOpenCreateModal,
}: BountiesPageProps) {
  const totalEscrow = bounties.reduce((sum, b) => sum + b.remaining, 0)
  const totalPaid = bounties.reduce((sum, b) => sum + b.paid_out, 0)
  const totalReports = bounties.reduce((sum, b) => sum + b.reports.length, 0)

  return (
    <div className="space-y-6">
      <section className="flex flex-col justify-between gap-4 rounded-2xl border border-slate-800/90 bg-gradient-to-br from-[#0d1526] to-[#080d17] p-6 sm:flex-row sm:items-center">
        <div className="max-w-2xl">
          <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-[11px] font-semibold text-emerald-300">
            NATIVE GNOT ESCROW · FRONT-RUN-PROOF SHA-256 COMMIT-REVEAL · ANTI-RUG LOCK
          </div>
          <h1 className="mt-2.5 text-2xl font-bold text-white">
            Security &amp; Counterexample Bounty Arena
          </h1>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
            Formal verification narrows the attack surface — economic incentives test the boundary. Sponsors lock real <code className="text-emerald-300">ugnot</code> in <code className="text-cyan-300">gno.land/r/ltzmaxwell/gnosight/bounties</code>; whitehats commit sealed SHA-256 hashes locally before revealing exploits or prover counterexamples.
          </p>
        </div>

        <button
          type="button"
          onClick={onOpenCreateModal}
          className="inline-flex shrink-0 items-center gap-2 rounded-xl bg-gradient-to-r from-emerald-500 to-cyan-500 px-4 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-emerald-500/20 transition hover:brightness-110"
        >
          <ShieldPlus className="h-4 w-4" />
          Lock New GNOT Bounty
        </button>
      </section>

      {/* Summary KPIs */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-[#0c111d] p-4">
          <div className="text-xs text-slate-400">Active Escrow Pool</div>
          <div className="mt-1.5 font-mono text-2xl font-bold text-emerald-300">
            {formatGnot(totalEscrow, 0)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Held directly by realm custody (no admin drain)
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-[#0c111d] p-4">
          <div className="text-xs text-slate-400">Lifetime Paid Out</div>
          <div className="mt-1.5 font-mono text-2xl font-bold text-cyan-300">
            {formatGnot(totalPaid, 0)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Direct Banker SendCoins to whitehat address
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-[#0c111d] p-4">
          <div className="text-xs text-slate-400">Sealed Disclosures</div>
          <div className="mt-1.5 font-mono text-2xl font-bold text-white">
            {totalReports}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Open reports block sponsor withdrawal automatically
          </div>
        </div>
      </div>

      {/* Bounty Cards */}
      <div className="space-y-4">
        {loading ? (
          <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-12 text-center text-sm text-slate-400">
            Loading GNOT bounty escrows…
          </div>
        ) : bounties.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-12 text-center text-sm text-slate-400">
            No bounties created yet.
          </div>
        ) : (
          bounties.map((b) => (
            <div
              key={b.id}
              className="rounded-2xl border border-slate-800/90 bg-[#0c111d] p-5 transition hover:border-slate-700"
            >
              <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
                <div className="min-w-0 flex-1 space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-cyan-300">
                      {b.id}
                    </span>
                    <button
                      type="button"
                      onClick={() => onInspectPackage(b.pkg_path)}
                      className="inline-flex items-center gap-1 font-mono text-xs font-semibold text-slate-200 underline-offset-4 hover:text-cyan-300 hover:underline"
                    >
                      {shortPkgName(b.pkg_path)}
                      <ExternalLink className="h-3 w-3" />
                    </button>
                    <span className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                      <ShieldCheck className="h-3 w-3" />
                      {b.active ? 'ACTIVE ESCROW' : 'CLOSED'}
                    </span>
                  </div>

                  <h2 className="text-base font-bold text-white">{b.title}</h2>
                  <p className="text-xs leading-relaxed text-slate-400">
                    {b.target_invariants}
                  </p>

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-slate-500">
                    <span>srcHash: {formatShortHash(b.src_hash, 10)}</span>
                    <span>Sponsor: {formatShortAddr(b.sponsor)}</span>
                    <span className="inline-flex items-center gap-1 text-slate-400">
                      <Clock className="h-3 w-3" />
                      {formatDaysRemaining(b.expires_at)}
                    </span>
                  </div>
                </div>

                {/* Escrow & Caps */}
                <div className="flex shrink-0 flex-col items-stretch gap-3 lg:w-72">
                  <div className="rounded-xl border border-emerald-500/25 bg-slate-950/80 p-3.5">
                    <div className="flex items-center justify-between text-[11px] text-slate-400">
                      <span className="inline-flex items-center gap-1">
                        <Coins className="h-3.5 w-3.5 text-emerald-400" />
                        Remaining Escrow
                      </span>
                      <span className="font-mono text-base font-bold text-emerald-300">
                        {formatGnot(b.remaining, 0)}
                      </span>
                    </div>
                    <div className="mt-2.5 grid grid-cols-3 gap-1.5 border-t border-slate-800/80 pt-2.5 text-center font-mono text-[10px]">
                      <div>
                        <div className="text-rose-400">CRIT</div>
                        <div className="text-slate-200">
                          {formatGnot(b.critical_max, 0)}
                        </div>
                      </div>
                      <div className="border-x border-slate-800">
                        <div className="text-orange-400">HIGH</div>
                        <div className="text-slate-200">
                          {formatGnot(b.high_max, 0)}
                        </div>
                      </div>
                      <div>
                        <div className="text-amber-400">MED</div>
                        <div className="text-slate-200">
                          {formatGnot(b.medium_max, 0)}
                        </div>
                      </div>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => onCommitBounty(b)}
                    disabled={!b.active}
                    className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:brightness-110 disabled:opacity-40"
                  >
                    <Lock className="h-3.5 w-3.5" />
                    Commit Sealed Report
                  </button>
                </div>
              </div>

              {/* Committed Reports Log */}
              {b.reports.length > 0 && (
                <div className="mt-4 border-t border-slate-800/80 pt-3.5">
                  <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Sealed Disclosure Ledger ({b.reports.length})
                  </div>
                  <div className="space-y-1.5">
                    {b.reports.map((r) => (
                      <div
                        key={r.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 font-mono text-[11px]"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-cyan-300">{r.id}</span>
                          <SeverityBadge severity={r.severity} />
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-200">
                            {r.status}
                          </span>
                          <span className="text-slate-400">
                            by {formatShortAddr(r.reporter)}
                          </span>
                        </div>
                        <div className="flex items-center gap-3 text-slate-500">
                          <span title={r.commit_hash}>
                            commit:{formatShortHash(r.commit_hash, 10)}
                          </span>
                          <span>{formatUnixDate(r.committed_at)}</span>
                          {r.payout ? (
                            <span className="inline-flex items-center gap-1 text-emerald-300">
                              <CheckCircle2 className="h-3 w-3" />
                              {formatGnot(r.payout, 0)}
                            </span>
                          ) : null}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  )
}
