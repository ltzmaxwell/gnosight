import {
  Cpu,
  FlaskConical,
  Layers,
  ScanSearch,
  Shield,
  Sparkles,
  Wallet,
} from 'lucide-react'
import { formatGnot, formatShortAddr } from '../lib/format'
import type { WalletState } from '../lib/adena'
import type { HealthResponse } from '../lib/types'

export type NavTab = 'directory' | 'inspect' | 'bounties' | 'xray' | 'aion'

interface NavbarProps {
  activeTab: NavTab
  onNavigate: (tab: NavTab) => void
  health: HealthResponse | null
  wallet: WalletState
  onConnectAdena: () => void
  onSwitchDemo: () => void
  walletError: string | null
  connecting: boolean
}

export function Navbar({
  activeTab,
  onNavigate,
  health,
  wallet,
  onConnectAdena,
  onSwitchDemo,
  walletError,
  connecting,
}: NavbarProps) {
  const navItems: Array<{ id: NavTab; label: string; icon: typeof Shield }> = [
    { id: 'directory', label: 'Trust Ledger', icon: Shield },
    { id: 'bounties', label: 'Bounty Arena', icon: Layers },
    { id: 'xray', label: 'Live X-Ray Lab', icon: ScanSearch },
    { id: 'aion', label: 'Aion → Gno Lab', icon: Sparkles },
  ]

  return (
    <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-[#07090f]/90 backdrop-blur-xl">
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-6">
          <button
            type="button"
            onClick={() => onNavigate('directory')}
            className="group flex items-center gap-2.5 text-left"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-gradient-to-br from-cyan-500/20 to-emerald-500/15 shadow-sm shadow-cyan-500/10 transition group-hover:border-cyan-400">
              <Cpu className="h-5 w-5 text-cyan-300" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-base font-bold tracking-tight text-white">
                  GnoSight
                </span>
                <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-300">
                  IR + PROOFS
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Honest Verification &amp; Bounties on gno.land
              </p>
            </div>
          </button>

          <nav className="flex items-center gap-1">
            {navItems.map((item) => {
              const Icon = item.icon
              const active =
                activeTab === item.id ||
                (activeTab === 'inspect' && item.id === 'directory')
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onNavigate(item.id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    active
                      ? 'bg-slate-800/90 text-white shadow-inner ring-1 ring-slate-700/80'
                      : 'text-slate-400 hover:bg-slate-900/70 hover:text-slate-200'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {item.label}
                </button>
              )
            })}
          </nav>
        </div>

        <div className="flex items-center gap-2.5">
          {health && (
            <div
              title={`GnoVM Commit: ${health.gnovm_commit} | Registry: ${health.registry_pkg}`}
              className="hidden items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/80 px-2.5 py-1.5 font-mono text-[11px] text-slate-400 lg:flex"
            >
              <span className="h-2 w-2 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]" />
              <span className="text-slate-200">{health.chain_id}</span>
              <span className="text-slate-600">·</span>
              <span>vm:{health.gnovm_commit.slice(0, 8)}</span>
            </div>
          )}

          {wallet.mode === 'adena' ? (
            <div className="flex items-center gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 text-xs">
              <Wallet className="h-3.5 w-3.5 text-emerald-400" />
              <span className="font-mono text-emerald-200">
                {formatShortAddr(wallet.address)}
              </span>
              {wallet.balanceUgnot !== null && (
                <span className="hidden font-mono text-[11px] text-emerald-300/80 sm:inline">
                  ({formatGnot(wallet.balanceUgnot, 1)})
                </span>
              )}
              <button
                type="button"
                onClick={onSwitchDemo}
                className="ml-1 rounded border border-emerald-500/30 px-1.5 py-0.5 text-[10px] text-emerald-300 hover:bg-emerald-500/20"
              >
                Demo
              </button>
            </div>
          ) : (
            <div className="flex items-center gap-2">
              <div
                title="Local interactive Demo Mode (no on-chain gas required)"
                className="hidden items-center gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200 sm:flex"
              >
                <FlaskConical className="h-3.5 w-3.5 text-amber-400" />
                <span>Demo Mode</span>
              </div>
              <button
                type="button"
                onClick={onConnectAdena}
                disabled={connecting}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
              >
                <Wallet className="h-3.5 w-3.5" />
                {connecting ? 'Connecting…' : 'Connect Adena'}
              </button>
            </div>
          )}
        </div>
      </div>

      {walletError && (
        <div className="border-t border-amber-500/25 bg-amber-500/10 px-4 py-1.5 text-center text-xs text-amber-200">
          {walletError} — continuing in local Demo Mode so you can test every flow without gas.
        </div>
      )}
    </header>
  )
}
