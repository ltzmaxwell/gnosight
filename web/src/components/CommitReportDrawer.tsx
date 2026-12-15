import { useEffect, useState } from 'react'
import {
  CheckCircle2,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  X,
} from 'lucide-react'
import { commitDemoReport } from '../lib/api'
import { txCommitReport, type WalletState } from '../lib/adena'
import {
  computeCommitHashHex,
  formatGnot,
  generateRandomSalt,
} from '../lib/format'
import type { BountyReport, BountyView } from '../lib/types'
import { CopyButton } from './Badges'

interface CommitReportDrawerProps {
  bounty: BountyView | null
  wallet: WalletState
  onClose: () => void
  onCommitted: (bountyId: string, report: BountyReport) => void
}

export function CommitReportDrawer({
  bounty,
  wallet,
  onClose,
  onCommitted,
}: CommitReportDrawerProps) {
  const [severity, setSeverity] = useState<'CRITICAL' | 'HIGH' | 'MEDIUM'>(
    'CRITICAL',
  )
  const [payload, setPayload] = useState('')
  const [salt, setSalt] = useState(() => generateRandomSalt())
  const [commitHash, setCommitHash] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState<{
    reportId: string
    txHash?: string
    mode: 'adena' | 'demo'
  } | null>(null)

  useEffect(() => {
    if (!bounty) return
    setDone(null)
    setError(null)
    setPayload('')
    setSalt(generateRandomSalt())
  }, [bounty?.id])

  useEffect(() => {
    let active = true
    if (!payload.trim()) {
      setCommitHash('')
      return
    }
    computeCommitHashHex(wallet.address, payload, salt).then((h) => {
      if (active) setCommitHash(h)
    })
    return () => {
      active = false
    }
  }, [wallet.address, payload, salt])

  if (!bounty) return null

  const revealSecretBundle = JSON.stringify(
    {
      bounty_id: bounty.id,
      pkg_path: bounty.pkg_path,
      reporter: wallet.address,
      severity,
      commit_hash: commitHash,
      payload,
      salt,
    },
    null,
    2,
  )

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!payload.trim() || commitHash.length !== 64) {
      setError('Enter your counterexample or vulnerability summary first.')
      return
    }
    setSubmitting(true)
    setError(null)
    try {
      if (wallet.mode === 'adena') {
        const txHash = await txCommitReport({
          caller: wallet.address,
          bountyId: bounty.id,
          severity,
          commitHash,
        })
        const localReport: BountyReport = {
          id: `onchain-${txHash.slice(0, 8)}`,
          bounty_id: bounty.id,
          reporter: wallet.address,
          severity,
          commit_hash: commitHash,
          status: 'COMMITTED',
          committed_at: Math.floor(Date.now() / 1000),
        }
        onCommitted(bounty.id, localReport)
        setDone({ reportId: localReport.id, txHash, mode: 'adena' })
      } else {
        const report = await commitDemoReport(bounty.id, {
          reporter: wallet.address,
          severity,
          commit_hash: commitHash,
        })
        onCommitted(bounty.id, report)
        setDone({ reportId: report.id, mode: 'demo' })
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Commit failed')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm">
      <div className="flex h-full w-full max-w-xl flex-col border-l border-slate-800 bg-[#0b101b] shadow-2xl">
        <div className="flex items-start justify-between border-b border-slate-800 px-6 py-4">
          <div>
            <div className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-cyan-400" />
              <h2 className="text-base font-bold text-white">
                Commit Sealed Disclosure
              </h2>
            </div>
            <p className="mt-0.5 font-mono text-xs text-slate-400">
              {bounty.id} · {bounty.pkg_path}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="xray-scroll flex-1 overflow-y-auto px-6 py-5">
          <div className="rounded-lg border border-cyan-500/25 bg-cyan-500/5 p-3.5 text-xs text-slate-300">
            <p className="font-semibold text-cyan-200">
              Front-Run-Proof Commit-Reveal Protocol
            </p>
            <p className="mt-1 leading-relaxed text-slate-400">
              Only the SHA-256 digest <code className="text-cyan-300">sha256(reporter:payload:salt)</code> is sent on-chain. Your exploit or formal counterexample stays strictly in your browser until you reveal it after sponsor acknowledgement.
            </p>
          </div>

          <div className="mt-4 grid grid-cols-3 gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-center text-xs">
            <div>
              <div className="text-[10px] uppercase tracking-wider text-rose-400">
                Critical Max
              </div>
              <div className="mt-0.5 font-mono font-semibold text-white">
                {formatGnot(bounty.critical_max, 0)}
              </div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-orange-400">
                High Max
              </div>
              <div className="mt-0.5 font-mono font-semibold text-white">
                {formatGnot(bounty.high_max, 0)}
              </div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-amber-400">
                Medium Max
              </div>
              <div className="mt-0.5 font-mono font-semibold text-white">
                {formatGnot(bounty.medium_max, 0)}
              </div>
            </div>
          </div>

          {done ? (
            <div className="mt-5 space-y-4">
              <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4">
                <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
                  <CheckCircle2 className="h-5 w-5" />
                  Commitment Locked ({done.mode === 'adena' ? 'On-Chain' : 'Demo'})
                </div>
                <p className="mt-1.5 text-xs text-slate-300">
                  Report ID:{' '}
                  <span className="font-mono text-white">{done.reportId}</span>
                  {done.txHash && (
                    <>
                      {' · '}Tx:{' '}
                      <span className="font-mono text-emerald-200">
                        {done.txHash}
                      </span>
                    </>
                  )}
                </p>
                <p className="mt-2 text-xs text-amber-200">
                  Save the Reveal Secret Bundle below now! Without the exact payload and salt, you cannot call <code>RevealReport</code> later.
                </p>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#070a12] p-3">
                <div className="mb-2 flex items-center justify-between">
                  <span className="font-mono text-[11px] font-semibold text-slate-300">
                    reveal-secret-{bounty.id}.json
                  </span>
                  <CopyButton text={revealSecretBundle} label="Copy Secret Bundle" />
                </div>
                <pre className="max-h-56 overflow-auto font-mono text-[11px] text-emerald-300/90">
                  {revealSecretBundle}
                </pre>
              </div>

              <button
                type="button"
                onClick={onClose}
                className="w-full rounded-lg bg-slate-800 py-2.5 text-xs font-semibold text-white hover:bg-slate-700"
              >
                Done
              </button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="mt-5 space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300">
                  Reporter Address
                </label>
                <div className="mt-1 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 font-mono text-xs text-slate-300">
                  {wallet.address}
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300">
                  Claimed Severity
                </label>
                <div className="mt-1.5 grid grid-cols-3 gap-2">
                  {(['CRITICAL', 'HIGH', 'MEDIUM'] as const).map((s) => (
                    <button
                      key={s}
                      type="button"
                      onClick={() => setSeverity(s)}
                      className={`rounded-lg border px-3 py-2 font-mono text-xs font-semibold transition ${
                        severity === s
                          ? s === 'CRITICAL'
                            ? 'border-rose-500 bg-rose-500/20 text-rose-200'
                            : s === 'HIGH'
                              ? 'border-orange-500 bg-orange-500/20 text-orange-200'
                              : 'border-amber-500 bg-amber-500/20 text-amber-200'
                          : 'border-slate-800 bg-slate-900 text-slate-400 hover:border-slate-700'
                      }`}
                    >
                      {s}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300">
                  Counterexample / Vulnerability Payload (Kept Local — Hashed in Browser)
                </label>
                <textarea
                  rows={5}
                  required
                  value={payload}
                  onChange={(e) => setPayload(e.target.value)}
                  placeholder="Example: Call SwapExact(1, 0) when reserveYes=1000000, reserveNo=999999 -> violates invariant k_after >= k_before; reproducible via gno test snippet..."
                  className="mt-1.5 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2.5 font-mono text-xs text-slate-100 placeholder-slate-600 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <div className="flex items-center justify-between">
                  <label className="flex items-center gap-1.5 text-xs font-medium text-slate-300">
                    <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
                    Secret Salt
                  </label>
                  <button
                    type="button"
                    onClick={() => setSalt(generateRandomSalt())}
                    className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300"
                  >
                    <RefreshCw className="h-3 w-3" /> Regenerate
                  </button>
                </div>
                <input
                  type="text"
                  value={salt}
                  onChange={(e) => setSalt(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#070a12] p-3">
                <div className="flex items-center justify-between text-[11px] text-slate-400">
                  <span>Computed SHA-256 Commit Digest (Sent On-Chain)</span>
                  {commitHash && <CopyButton text={commitHash} label="Copy Hash" />}
                </div>
                <div className="mt-1.5 break-all font-mono text-xs text-cyan-300">
                  {commitHash || 'Type your payload above to compute SHA-256 commitment…'}
                </div>
              </div>

              {error && (
                <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-2 text-xs text-rose-200">
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={submitting || commitHash.length !== 64}
                className="w-full rounded-lg bg-gradient-to-r from-cyan-500 to-emerald-500 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-40"
              >
                {submitting
                  ? 'Submitting Commitment…'
                  : wallet.mode === 'adena'
                    ? 'Sign & Commit Report via Adena'
                    : 'Commit Sealed Report (Demo Mode)'}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  )
}
