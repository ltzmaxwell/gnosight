import { useState } from 'react'
import {
  AlertOctagon,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FileWarning,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react'
import type { LayerKey } from '../lib/types'

export function VerdictBadge({
  verdict,
  size = 'sm',
}: {
  verdict: string
  size?: 'xs' | 'sm' | 'md'
}) {
  const v = verdict.toUpperCase()
  const pad =
    size === 'xs'
      ? 'px-1.5 py-0.5 text-[10px]'
      : size === 'md'
        ? 'px-3 py-1 text-xs'
        : 'px-2 py-0.5 text-[11px]'

  if (v === 'PROVED') {
    return (
      <span
        className={`inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 font-semibold tracking-wide text-emerald-300 ${pad}`}
      >
        <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
        PROVED
      </span>
    )
  }
  if (v === 'REVOKED') {
    return (
      <span
        className={`inline-flex items-center gap-1 rounded-full border border-rose-500/50 bg-rose-500/20 font-semibold tracking-wide text-rose-200 ${pad}`}
      >
        <ShieldOff className="h-3.5 w-3.5 shrink-0" />
        REVOKED
      </span>
    )
  }
  if (v === 'REFUSED') {
    return (
      <span
        className={`inline-flex items-center gap-1 rounded-full border border-orange-500/40 bg-orange-500/15 font-semibold tracking-wide text-orange-300 ${pad}`}
      >
        <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
        REFUSED
      </span>
    )
  }
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 font-semibold tracking-wide text-amber-200 ${pad}`}
    >
      <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
      {v || 'PARTIAL'}
    </span>
  )
}

export function ScopeBadge({ scope }: { scope: string }) {
  const isFull = scope.toLowerCase() === 'package'
  return (
    <span
      title={
        isFull
          ? 'Full package analyzed and bound by srcHash'
          : 'Excerpt only — not a full-package proof; cannot claim full PROVED'
      }
      className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${
        isFull
          ? 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300'
          : 'border-amber-500/40 bg-amber-500/10 text-amber-300'
      }`}
    >
      {isFull ? (
        <CheckCircle2 className="h-3 w-3" />
      ) : (
        <FileWarning className="h-3 w-3" />
      )}
      scope:{isFull ? 'package' : scope || 'excerpt'}
    </span>
  )
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toUpperCase()
  if (s === 'CRITICAL') {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-rose-500/50 bg-rose-500/20 px-2 py-0.5 font-mono text-[10px] font-bold tracking-wider text-rose-200">
        <AlertOctagon className="h-3 w-3" />
        CRITICAL
      </span>
    )
  }
  if (s === 'HIGH') {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-orange-500/45 bg-orange-500/15 px-2 py-0.5 font-mono text-[10px] font-bold tracking-wider text-orange-200">
        HIGH
      </span>
    )
  }
  if (s === 'MEDIUM') {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-bold tracking-wider text-amber-200">
        MEDIUM
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-1 rounded border border-slate-600/50 bg-slate-800 px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-slate-300">
      {s || 'INFO'}
    </span>
  )
}

export const LAYER_META: Record<
  LayerKey,
  {
    label: string
    short: string
    activeClass: string
    pillClass: string
    dotClass: string
    description: string
  }
> = {
  persisted: {
    label: 'Persisted State',
    short: 'State',
    activeClass: 'border-amber-500/50 bg-amber-500/15 text-amber-200',
    pillClass: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
    dotClass: 'bg-amber-400',
    description: 'Package-level variables persisted across GnoVM realm blocks',
  },
  capture: {
    label: 'Closure Captures',
    short: 'Captures',
    activeClass: 'border-violet-500/50 bg-violet-500/15 text-violet-200',
    pillClass: 'border-violet-500/40 bg-violet-500/15 text-violet-200',
    dotClass: 'bg-violet-400',
    description: 'Free variables captured by closure literals (<~var> in GnoVM IR)',
  },
  crossing: {
    label: 'Crossing & Banker',
    short: 'Crossing',
    activeClass: 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200',
    pillClass: 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200',
    dotClass: 'bg-cyan-400',
    description: 'Crossing entrypoints (cur realm), Banker minting, OriginSend boundaries',
  },
  spec: {
    label: 'gnoprove Specs',
    short: 'Specs',
    activeClass: 'border-emerald-500/50 bg-emerald-500/15 text-emerald-200',
    pillClass: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200',
    dotClass: 'bg-emerald-400',
    description: '// @ requires, ensures, nopanic, decreases, invariant, preserves',
  },
  finding: {
    label: 'Security Findings',
    short: 'Findings',
    activeClass: 'border-rose-500/50 bg-rose-500/15 text-rose-200',
    pillClass: 'border-rose-500/50 bg-rose-500/20 text-rose-200',
    dotClass: 'bg-rose-400',
    description: 'Static GnoVM security analyzer alerts (GNO-001..GNO-005)',
  },
}

export function CopyButton({
  text,
  label = 'Copy',
  className = '',
}: {
  text: string
  label?: string
  className?: string
}) {
  const [copied, setCopied] = useState(false)

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      setTimeout(() => setCopied(false), 1800)
    } catch {
      // Fallback for non-HTTPS contexts
      const ta = document.createElement('textarea')
      ta.value = text
      document.body.appendChild(ta)
      ta.select()
      document.execCommand('copy')
      document.body.removeChild(ta)
      setCopied(true)
      setTimeout(() => setCopied(false), 1800)
    }
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      className={`inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-900/90 px-2.5 py-1 text-xs font-medium text-slate-300 transition hover:border-slate-500 hover:text-white ${className}`}
    >
      {copied ? (
        <>
          <Check className="h-3.5 w-3.5 text-emerald-400" />
          <span className="text-emerald-300">Copied</span>
        </>
      ) : (
        <>
          <Copy className="h-3.5 w-3.5" />
          <span>{label}</span>
        </>
      )}
    </button>
  )
}
