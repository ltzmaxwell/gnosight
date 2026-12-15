import { useMemo, useState } from 'react'
import {
  AlertOctagon,
  ArrowRight,
  Coins,
  FileCode2,
  ScanSearch,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react'
import { ScopeBadge, VerdictBadge } from '../components/Badges'
import { formatGnot, formatShortHash, shortPkgName } from '../lib/format'
import type { HealthResponse, PackageSummary } from '../lib/types'

interface DirectoryPageProps {
  packages: PackageSummary[]
  health: HealthResponse | null
  loading: boolean
  onInspectPackage: (pkgPath: string) => void
  onOpenXRayLab: () => void
  onOpenBounties: () => void
}

export function DirectoryPage({
  packages,
  health,
  loading,
  onInspectPackage,
  onOpenXRayLab,
  onOpenBounties,
}: DirectoryPageProps) {
  const [query, setQuery] = useState('')
  const [verdictFilter, setVerdictFilter] = useState<string>('ALL')
  const [scopeFilter, setScopeFilter] = useState<string>('all')

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return packages.filter((p) => {
      if (verdictFilter !== 'ALL' && p.verdict.toUpperCase() !== verdictFilter) {
        return false
      }
      if (scopeFilter !== 'all' && p.scope.toLowerCase() !== scopeFilter) {
        return false
      }
      if (!q) return true
      return (
        p.pkg_path.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q) ||
        p.description.toLowerCase().includes(q) ||
        p.prover.toLowerCase().includes(q)
      )
    })
  }, [packages, query, verdictFilter, scopeFilter])

  const totalFindings = packages.reduce((acc, p) => acc + p.finding_count, 0)

  return (
    <div className="space-y-6">
      {/* Hero Banner */}
      <section className="relative overflow-hidden rounded-2xl border border-slate-800/90 bg-gradient-to-br from-[#0d1424] via-[#0a101d] to-[#080d17] p-6 sm:p-8">
        <div className="pointer-events-none absolute -right-24 -top-24 h-72 w-72 rounded-full bg-cyan-500/10 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-24 left-1/3 h-64 w-64 rounded-full bg-emerald-500/8 blur-3xl" />

        <div className="relative flex flex-col justify-between gap-6 lg:flex-row lg:items-end">
          <div className="max-w-3xl">
            <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-[11px] font-semibold tracking-wide text-cyan-300">
              <span>RADICAL HONESTY PROOF REGISTRY · STATIC GNOVM IR X-RAY · NATIVE GNOT BOUNTIES</span>
            </div>
            <h1 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
              Inspect What GnoVM Persists, What <span className="text-cyan-300">gnoprove</span> Proved — And What It Assumed.
            </h1>
            <p className="mt-2.5 text-sm leading-relaxed text-slate-400">
              “A verification record that drops the premises is a sticker, not evidence.” GnoSight binds every proof certificate to its exact <code className="text-slate-200">srcHash</code> and GnoVM commit, distinguishes <code className="text-cyan-300">package</code> vs <code className="text-amber-300">excerpt</code> scope, surfaces transparent <code className="text-rose-300">REVOKED</code> disclosures, and pairs static X-Ray overlays with front-run-proof GNOT counterexample bounties.
            </p>
          </div>

          <div className="flex shrink-0 flex-wrap gap-2.5">
            <button
              type="button"
              onClick={onOpenXRayLab}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-500 px-4 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:brightness-110"
            >
              <ScanSearch className="h-4 w-4" />
              Paste .gno in Live X-Ray Lab
            </button>
            <button
              type="button"
              onClick={onOpenBounties}
              className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900/90 px-4 py-2.5 text-xs font-semibold text-slate-200 transition hover:border-slate-500 hover:text-white"
            >
              <Coins className="h-4 w-4 text-emerald-400" />
              Browse Bounty Escrows
            </button>
          </div>
        </div>
      </section>

      {/* KPI Strip */}
      <section className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800/90 bg-[#0c111d] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Indexed Packages</span>
            <FileCode2 className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-white">
            {health?.package_count ?? packages.length}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            {totalFindings} static GnoVM alerts flagged
          </div>
        </div>

        <div className="rounded-xl border border-emerald-500/25 bg-[#0c111d] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Active Proof Certs</span>
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-emerald-300">
            {health?.active_certs ??
              packages.filter((p) => p.verdict !== 'REVOKED').length}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            gnoprove/cert/v2 + aion/cert/v1 (Ed25519 + dual SMT)
          </div>
        </div>

        <div className="rounded-xl border border-rose-500/30 bg-[#0c111d] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Transparent Revocations</span>
            <ShieldOff className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-rose-300">
            {health?.revoked_certs ??
              packages.filter((p) => p.verdict === 'REVOKED').length}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Soundness gaps disclosed openly on-chain
          </div>
        </div>

        <div className="rounded-xl border border-cyan-500/25 bg-[#0c111d] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Locked Bounty Escrow</span>
            <Coins className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-cyan-200">
            {formatGnot(health?.total_bounty_lock ?? 0, 0)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Front-run-proof SHA-256 commit-reveal
          </div>
        </div>
      </section>

      {/* Filter Bar */}
      <section className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800/80 bg-[#0b101b] p-3.5">
        <div className="relative min-w-[240px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by package path, category, prover, or keyword (e.g. fpmm, wugnot, ownable)..."
            className="w-full rounded-lg border border-slate-800 bg-slate-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-[11px]">
            {(['ALL', 'PROVED', 'PARTIAL', 'REVOKED'] as const).map((v) => (
              <button
                key={v}
                type="button"
                onClick={() => setVerdictFilter(v)}
                className={`rounded-md px-2.5 py-1 font-semibold transition ${
                  verdictFilter === v
                    ? 'bg-slate-800 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {v}
              </button>
            ))}
          </div>

          <div className="flex items-center rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-[11px]">
            {(['all', 'package', 'excerpt'] as const).map((sc) => (
              <button
                key={sc}
                type="button"
                onClick={() => setScopeFilter(sc)}
                className={`rounded-md px-2.5 py-1 font-mono font-medium transition ${
                  scopeFilter === sc
                    ? 'bg-slate-800 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sc === 'all' ? 'scope:*' : `scope:${sc}`}
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* Package Ledger List */}
      <section className="space-y-3">
        {loading ? (
          <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-12 text-center text-sm text-slate-400">
            Indexing packages, certificates, and static GnoVM X-Ray projections…
          </div>
        ) : filtered.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-12 text-center text-sm text-slate-400">
            No packages match your current filter.
          </div>
        ) : (
          filtered.map((pkg) => {
            const isRevoked = pkg.verdict.toUpperCase() === 'REVOKED'
            return (
              <div
                key={pkg.pkg_path}
                onClick={() => onInspectPackage(pkg.pkg_path)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onInspectPackage(pkg.pkg_path)
                  }
                }}
                className={`group cursor-pointer rounded-xl border p-4 transition sm:p-5 ${
                  isRevoked
                    ? 'border-rose-500/40 bg-gradient-to-r from-rose-950/20 via-[#0c111d] to-[#0c111d] hover:border-rose-400/70'
                    : 'border-slate-800/90 bg-[#0c111d] hover:border-cyan-500/50 hover:bg-[#0e1525]'
                }`}
              >
                <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
                  <div className="min-w-0 flex-1 space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm font-bold text-white group-hover:text-cyan-300">
                        {shortPkgName(pkg.pkg_path)}
                      </span>
                      <VerdictBadge verdict={pkg.verdict} />
                      <ScopeBadge scope={pkg.scope} />
                      {pkg.attestation_verified && (
                        <span className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                          <ShieldCheck className="h-3 w-3" />
                          Ed25519 Verified
                        </span>
                      )}
                      <span className="rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5 text-[10px] font-medium uppercase tracking-wider text-slate-400">
                        {pkg.category}
                      </span>
                      {pkg.cert_id && (
                        <span className="rounded border border-slate-800 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                          {pkg.cert_id}
                        </span>
                      )}
                    </div>

                    <p className="text-xs leading-relaxed text-slate-400">
                      {pkg.description}
                    </p>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-slate-500">
                      <span>srcHash: {formatShortHash(pkg.src_hash, 10)}</span>
                      <span>prover: {pkg.prover}</span>
                      {pkg.backends && pkg.backends.length > 0 && (
                        <span className="text-cyan-400/80">
                          backends: {pkg.backends.join(' + ')}
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Metrics Grid */}
                  <div className="flex shrink-0 flex-wrap items-center gap-3 lg:flex-nowrap">
                    <div className="grid grid-cols-4 gap-2 rounded-lg border border-slate-800/90 bg-slate-950/70 px-3 py-2 text-center font-mono text-[11px]">
                      <div>
                        <div className="text-[10px] text-slate-500">PROVED</div>
                        <div className="font-bold text-emerald-300">
                          {pkg.proved_count}
                        </div>
                      </div>
                      <div className="border-l border-slate-800 pl-2">
                        <div className="text-[10px] text-slate-500">UNCHECKED</div>
                        <div
                          className={`font-bold ${
                            pkg.premises_count > 0
                              ? 'text-amber-300'
                              : 'text-emerald-300'
                          }`}
                        >
                          {pkg.premises_count}
                        </div>
                      </div>
                      <div className="border-l border-slate-800 pl-2">
                        <div className="text-[10px] text-slate-500">VM-TEST</div>
                        <div className="font-bold text-cyan-300">
                          {pkg.premises_tested_count}
                        </div>
                      </div>
                      <div className="border-l border-slate-800 pl-2">
                        <div className="text-[10px] text-slate-500">REFUSED</div>
                        <div
                          className={`font-bold ${
                            pkg.refused_count > 0
                              ? 'text-orange-300'
                              : 'text-slate-400'
                          }`}
                        >
                          {pkg.refused_count}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-col items-end gap-1.5">
                      {pkg.finding_count > 0 ? (
                        <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-200">
                          {pkg.critical_findings > 0 ? (
                            <AlertOctagon className="h-3 w-3" />
                          ) : (
                            <ShieldAlert className="h-3 w-3" />
                          )}
                          {pkg.finding_count} finding
                          {pkg.finding_count === 1 ? '' : 's'}
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                          0 static alerts
                        </span>
                      )}

                      {pkg.bounty_remaining > 0 ? (
                        <span className="inline-flex items-center gap-1 rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-cyan-200">
                          <Coins className="h-3 w-3" />
                          {formatGnot(pkg.bounty_remaining, 0)} Bounty
                        </span>
                      ) : (
                        <span className="text-[11px] text-slate-500">
                          No active bounty
                        </span>
                      )}
                    </div>

                    <div className="hidden pl-1 text-slate-500 transition group-hover:translate-x-0.5 group-hover:text-cyan-300 sm:block">
                      <ArrowRight className="h-4 w-4" />
                    </div>
                  </div>
                </div>
              </div>
            )
          })
        )}
      </section>
    </div>
  )
}
