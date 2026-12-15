import { useState } from 'react'
import { ShieldAlert, ShieldPlus, X } from 'lucide-react'
import { createDemoBounty } from '../lib/api'
import { txCreateBounty, type WalletState } from '../lib/adena'
import type { BountyView } from '../lib/types'

interface CreateBountyModalProps {
  open: boolean
  wallet: WalletState
  defaultPkgPath?: string
  defaultSrcHash?: string
  onClose: () => void
  onCreated: (bounty: BountyView) => void
}

export function CreateBountyModal({
  open,
  wallet,
  defaultPkgPath = 'gno.land/r/ltzmaxwell/gnocast/markets',
  defaultSrcHash = 'sha256:0000000000000000000000000000000000000000000000000000000000000000',
  onClose,
  onCreated,
}: CreateBountyModalProps) {
  const [pkgPath, setPkgPath] = useState(defaultPkgPath)
  const [srcHash, setSrcHash] = useState(defaultSrcHash)
  const [title, setTitle] = useState('')
  const [invariants, setInvariants] = useState('')
  const [amountGnot, setAmountGnot] = useState('50')
  const [days, setDays] = useState('90')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (!open) return null

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    const gnotNum = Number(amountGnot)
    const daysNum = Math.max(1, Math.min(365, Math.floor(Number(days) || 90)))
    if (!pkgPath.startsWith('gno.land/')) {
      setError('Package path must start with gno.land/')
      return
    }
    if (!title.trim() || !invariants.trim()) {
      setError('Title and target invariants are required.')
      return
    }
    if (!Number.isFinite(gnotNum) || gnotNum < 1) {
      setError('Escrow deposit must be at least 1 GNOT.')
      return
    }
    const depositUgnot = Math.round(gnotNum * 1_000_000)
    const nowSec = Math.floor(Date.now() / 1000)
    const expiresAt = nowSec + daysNum * 86400

    setSubmitting(true)
    try {
      if (wallet.mode === 'adena') {
        const txHash = await txCreateBounty({
          caller: wallet.address,
          pkgPath: pkgPath.trim(),
          srcHash: srcHash.trim(),
          title: title.trim(),
          targetInvariants: invariants.trim(),
          expiresAt,
          criticalMax: depositUgnot,
          highMax: Math.floor((depositUgnot * 40) / 100),
          mediumMax: Math.floor((depositUgnot * 15) / 100),
          depositUgnot,
        })
        onCreated({
          id: `bnt-${txHash.slice(0, 6)}`,
          pkg_path: pkgPath.trim(),
          src_hash: srcHash.trim(),
          title: title.trim(),
          target_invariants: invariants.trim(),
          sponsor: wallet.address,
          total_funded: depositUgnot,
          remaining: depositUgnot,
          paid_out: 0,
          critical_max: depositUgnot,
          high_max: Math.floor((depositUgnot * 40) / 100),
          medium_max: Math.floor((depositUgnot * 15) / 100),
          created_at: nowSec,
          expires_at: expiresAt,
          active: true,
          reports: [],
        })
      } else {
        const created = await createDemoBounty({
          pkg_path: pkgPath.trim(),
          title: title.trim(),
          target_invariants: invariants.trim(),
          sponsor: wallet.address,
          amount: depositUgnot,
          days: daysNum,
        })
        onCreated(created)
      }
      setTitle('')
      setInvariants('')
      onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create bounty')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-[#0b101b] shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-6 py-4">
          <div className="flex items-center gap-2">
            <ShieldPlus className="h-5 w-5 text-emerald-400" />
            <h2 className="text-base font-bold text-white">
              Lock New GNOT Security Bounty
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 px-6 py-5">
          <div>
            <label className="block text-xs font-medium text-slate-300">
              Target Gno Package Path
            </label>
            <input
              type="text"
              required
              value={pkgPath}
              onChange={(e) => setPkgPath(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Bound Source Hash (`srcHash`)
            </label>
            <input
              type="text"
              required
              value={srcHash}
              onChange={(e) => setSrcHash(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-300 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Bounty Title
            </label>
            <input
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Break vault solvency or supply gnoprove soundness counterexample"
              className="mt-1 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder-slate-600 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Target Invariants &amp; Scope
            </label>
            <textarea
              rows={3}
              required
              value={invariants}
              onChange={(e) => setInvariants(e.target.value)}
              placeholder="List the formal invariants, premises, or GnoVM rules in scope for payout..."
              className="mt-1 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder-slate-600 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-300">
                Escrow Deposit (GNOT)
              </label>
              <input
                type="number"
                min={1}
                step="1"
                required
                value={amountGnot}
                onChange={(e) => setAmountGnot(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs text-emerald-300 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">
                Duration (Days)
              </label>
              <input
                type="number"
                min={1}
                max={365}
                required
                value={days}
                onChange={(e) => setDays(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-[11px] text-slate-400">
            Anti-rug guarantee enforced in <code className="text-cyan-300">bounties.gno</code>: sponsors cannot withdraw escrow before expiry or while any committed/disputed report remains open.
          </div>

          {error && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-2 text-xs text-rose-200">
              <ShieldAlert className="h-4 w-4 shrink-0" />
              {error}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-lg bg-gradient-to-r from-emerald-500 to-cyan-500 px-5 py-2 text-xs font-bold text-slate-950 transition hover:brightness-110 disabled:opacity-50"
            >
              {submitting
                ? 'Locking Escrow…'
                : wallet.mode === 'adena'
                  ? `Deposit ${amountGnot} GNOT via Adena`
                  : `Create Demo Bounty (${amountGnot} GNOT)`}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}
