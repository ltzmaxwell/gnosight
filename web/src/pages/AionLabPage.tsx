import { useState } from 'react'
import {
  ArrowRight,
  CheckCircle2,
  Cpu,
  Sparkles,
  Terminal,
} from 'lucide-react'
import { CopyButton } from '../components/Badges'
import { XRayCodeViewer } from '../components/XRayCodeViewer'
import type { AionBlueprint } from '../lib/types'

interface AionLabPageProps {
  blueprints: AionBlueprint[]
  loading: boolean
}

export function AionLabPage({ blueprints, loading }: AionLabPageProps) {
  const [selectedId, setSelectedId] = useState<string>('')

  const active =
    blueprints.find((b) => b.id === selectedId) ?? blueprints[0] ?? null

  return (
    <div className="space-y-6">
      <section className="rounded-2xl border border-slate-800/90 bg-gradient-to-br from-[#0e1528] via-[#0a101d] to-[#080d17] p-6">
        <div className="inline-flex items-center gap-2 rounded-full border border-violet-500/35 bg-violet-500/10 px-3 py-1 text-[11px] font-semibold text-violet-300">
          AION LANG → EMIT-GNO → GNOPROVE → GNOLAND-1 NATIVE DEPLOYMENT
        </div>
        <h1 className="mt-2.5 flex items-center gap-2 text-2xl font-bold text-white">
          <Sparkles className="h-6 w-6 text-violet-400" />
          Aion → Gno Certified Blueprints
        </h1>
        <p className="mt-1.5 max-w-3xl text-xs leading-relaxed text-slate-400">
          Deploy native <code className="text-cyan-300">gno.land</code> realms without needing a separate Aion L1 chain. Author critical contracts in <code className="text-violet-300">Aion</code> with linear capabilities, explicit <code className="text-emerald-300">owns</code> / <code className="text-cyan-300">reads</code> effect signatures, and contract specs; compile directly to clean <code className="text-slate-200">.gno</code> annotated with <code className="text-emerald-300">// @ preserves</code> clauses ready for <code className="text-cyan-300">gnoprove</code> and on-chain attestation in GnoSight.
        </p>

        {/* Pipeline Diagram Strip */}
        <div className="mt-4 flex flex-wrap items-center gap-2 font-mono text-[11px]">
          {[
            '1. Author .ao (Linear Caps + Effects)',
            '2. aion emit-gno (Preserves // @ Specs)',
            '3. gnoprove -cert (Dual Silicon/Carbon)',
            '4. Deploy to gnoland-1 + Attest on GnoSight',
          ].map((step, i) => (
            <div key={step} className="flex items-center gap-2">
              <span className="rounded-lg border border-slate-700/80 bg-slate-950/80 px-2.5 py-1.5 text-slate-200">
                {step}
              </span>
              {i < 3 && <ArrowRight className="h-3.5 w-3.5 text-cyan-500" />}
            </div>
          ))}
        </div>
      </section>

      {loading ? (
        <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-12 text-center text-sm text-slate-400">
          Loading Aion → Gno certified blueprints…
        </div>
      ) : !active ? (
        <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-12 text-center text-sm text-slate-400">
          No blueprints available.
        </div>
      ) : (
        <div className="space-y-5">
          {/* Blueprint Selector Tabs */}
          <div className="flex flex-wrap gap-2">
            {blueprints.map((bp) => (
              <button
                key={bp.id}
                type="button"
                onClick={() => setSelectedId(bp.id)}
                className={`rounded-xl border px-4 py-2.5 text-left transition ${
                  bp.id === active.id
                    ? 'border-violet-500/50 bg-violet-500/15 text-white'
                    : 'border-slate-800 bg-[#0c111d] text-slate-400 hover:border-slate-700 hover:text-slate-200'
                }`}
              >
                <div className="text-xs font-bold">{bp.title}</div>
                <div className="mt-0.5 font-mono text-[10px] text-slate-400">
                  {bp.pkg_path}
                </div>
              </button>
            ))}
          </div>

          {/* Active Blueprint Summary + Commands + Guarantees */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-4 lg:col-span-7">
              <div className="flex items-center gap-2 text-xs font-bold text-white">
                <Cpu className="h-4 w-4 text-violet-400" />
                {active.title}
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                {active.description}
              </p>

              <div className="mt-4 space-y-2">
                <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#070a12] px-3 py-2 font-mono text-[11px]">
                  <div className="flex min-w-0 items-center gap-2">
                    <Terminal className="h-3.5 w-3.5 shrink-0 text-violet-400" />
                    <span className="truncate text-violet-200">
                      {active.emit_cmd}
                    </span>
                  </div>
                  <CopyButton text={active.emit_cmd} label="Copy" />
                </div>
                <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#070a12] px-3 py-2 font-mono text-[11px]">
                  <div className="flex min-w-0 items-center gap-2">
                    <Terminal className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    <span className="truncate text-emerald-200">
                      {active.verify_cmd}
                    </span>
                  </div>
                  <CopyButton text={active.verify_cmd} label="Copy" />
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-emerald-500/25 bg-[#0b101b] p-4 lg:col-span-5">
              <div className="text-xs font-bold text-emerald-300">
                Preserved Formal Guarantees
              </div>
              <ul className="mt-2.5 space-y-2">
                {active.guarantees.map((g, i) => (
                  <li
                    key={i}
                    className="flex items-start gap-2 text-xs text-slate-300"
                  >
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    <span>{g}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* Side-by-Side Aion Source vs Emitted Gno + Live X-Ray */}
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            <div className="overflow-hidden rounded-xl border border-violet-500/30 bg-[#0b101b] xl:col-span-5">
              <div className="flex items-center justify-between border-b border-slate-800 bg-[#111527] px-4 py-3">
                <div className="flex items-center gap-2">
                  <span className="rounded bg-violet-500/20 px-1.5 py-0.5 font-mono text-[10px] font-bold text-violet-300">
                    AION .ao
                  </span>
                  <span className="font-mono text-xs font-semibold text-white">
                    {active.id}.ao
                  </span>
                </div>
                <CopyButton text={active.aion_source} label="Copy .ao" />
              </div>
              <pre className="xray-scroll max-h-[680px] overflow-auto bg-[#070a13] p-4 font-mono text-[12px] leading-6 text-violet-100/90">
                {active.aion_source}
              </pre>
            </div>

            <div className="xl:col-span-7">
              <XRayCodeViewer
                sourceCode={active.emitted_gno}
                fileName={`${active.id}_emitted.gno`}
                xray={active.xray}
              />
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
