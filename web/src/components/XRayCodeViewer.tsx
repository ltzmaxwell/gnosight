import { useEffect, useMemo, useRef, useState } from 'react'
import { AlertTriangle, Eye, EyeOff, Layers } from 'lucide-react'
import { CopyButton, LAYER_META, SeverityBadge } from './Badges'
import type { LayerKey, LineTag, SecurityFinding, XRayReport } from '../lib/types'

interface XRayCodeViewerProps {
  sourceCode: string
  fileName: string
  xray: XRayReport
  focusLine?: number | null
  defaultLayers?: Record<LayerKey, boolean>
}

const ALL_LAYERS: LayerKey[] = [
  'persisted',
  'capture',
  'crossing',
  'spec',
  'finding',
]

export function XRayCodeViewer({
  sourceCode,
  fileName,
  xray,
  focusLine,
  defaultLayers,
}: XRayCodeViewerProps) {
  const [layers, setLayers] = useState<Record<LayerKey, boolean>>(
    defaultLayers ?? {
      persisted: true,
      capture: true,
      crossing: true,
      spec: true,
      finding: true,
    },
  )
  const [hoveredTag, setHoveredTag] = useState<LineTag | null>(null)
  const lineRefs = useRef<Record<number, HTMLDivElement | null>>({})

  useEffect(() => {
    if (focusLine && lineRefs.current[focusLine]) {
      lineRefs.current[focusLine]?.scrollIntoView({
        behavior: 'smooth',
        block: 'center',
      })
    }
  }, [focusLine])

  const lines = useMemo(() => sourceCode.split('\n'), [sourceCode])

  const layerCounts = useMemo(() => {
    const counts: Record<LayerKey, number> = {
      persisted: 0,
      capture: 0,
      crossing: 0,
      spec: 0,
      finding: 0,
    }
    for (const tag of xray.line_tags ?? []) {
      if (tag.layer in counts) {
        counts[tag.layer as LayerKey]++
      }
    }
    return counts
  }, [xray.line_tags])

  const tagsByLine = useMemo(() => {
    const m = new Map<number, LineTag[]>()
    for (const tag of xray.line_tags ?? []) {
      if (!layers[tag.layer]) continue
      const arr = m.get(tag.line) ?? []
      arr.push(tag)
      m.set(tag.line, arr)
    }
    return m
  }, [xray.line_tags, layers])

  const findingsByLine = useMemo(() => {
    const m = new Map<number, SecurityFinding[]>()
    if (!layers.finding) return m
    for (const f of xray.findings ?? []) {
      const arr = m.get(f.line) ?? []
      arr.push(f)
      m.set(f.line, arr)
    }
    return m
  }, [xray.findings, layers.finding])

  const toggleLayer = (k: LayerKey) => {
    setLayers((prev) => ({ ...prev, [k]: !prev[k] }))
  }

  const setAll = (on: boolean) => {
    setLayers({
      persisted: on,
      capture: on,
      crossing: on,
      spec: on,
      finding: on,
    })
  }

  const activeCount = ALL_LAYERS.filter((k) => layers[k]).length

  return (
    <div className="overflow-hidden rounded-xl border border-slate-800/90 bg-[#0b101b] shadow-xl">
      {/* Header + Overlay Toggle Bar */}
      <div className="border-b border-slate-800/90 bg-[#0e1422] px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <Layers className="h-4 w-4 text-cyan-400" />
            <span className="font-mono text-xs font-semibold text-slate-100">
              {fileName}
            </span>
            <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
              {lines.length} lines · static AST/IR projection
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setAll(activeCount < ALL_LAYERS.length)}
              className="inline-flex items-center gap-1 rounded-md border border-slate-700/80 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-300 hover:border-slate-500 hover:text-white"
            >
              {activeCount === ALL_LAYERS.length ? (
                <>
                  <EyeOff className="h-3 w-3" /> All Off
                </>
              ) : (
                <>
                  <Eye className="h-3 w-3" /> All On
                </>
              )}
            </button>
            <CopyButton text={sourceCode} label="Copy Source" />
          </div>
        </div>

        {/* 5 Toggleable GnoVM IR Overlay Pills */}
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
            X-Ray Overlays:
          </span>
          {ALL_LAYERS.map((k) => {
            const meta = LAYER_META[k]
            const enabled = layers[k]
            const count = layerCounts[k]
            return (
              <button
                key={k}
                type="button"
                title={meta.description}
                onClick={() => toggleLayer(k)}
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                  enabled
                    ? meta.activeClass
                    : 'border-slate-800 bg-slate-900/60 text-slate-500 hover:border-slate-700 hover:text-slate-300'
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    enabled ? meta.dotClass : 'bg-slate-600'
                  }`}
                />
                <span>{meta.label}</span>
                <span className="rounded bg-black/30 px-1 font-mono text-[10px]">
                  {count}
                </span>
              </button>
            )
          })}
        </div>

        {/* Live Inspector Tooltip Bar */}
        <div className="mt-2.5 min-h-[24px] rounded-md border border-slate-800/80 bg-[#080c15] px-3 py-1 text-[11px] text-slate-400">
          {hoveredTag ? (
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                  LAYER_META[hoveredTag.layer]?.pillClass ?? ''
                }`}
              >
                L{hoveredTag.line} · {hoveredTag.badge}
              </span>
              <span className="text-slate-200">{hoveredTag.tip}</span>
            </div>
          ) : (
            <span>
              Hover any inline X-Ray badge to inspect GnoVM persistence, closure capture (`&lt;~var&gt;`), crossing boundaries, specs, or security rules.
            </span>
          )}
        </div>
      </div>

      {xray.parse_error && (
        <div className="flex items-center gap-2 border-b border-rose-500/40 bg-rose-500/15 px-4 py-2 text-xs text-rose-200">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span className="font-mono">Parse warning: {xray.parse_error}</span>
        </div>
      )}

      {/* Code Lines */}
      <div className="xray-scroll max-h-[680px] overflow-auto bg-[#080c14] py-2 font-mono text-[12.5px] leading-6">
        {lines.map((lineText, idx) => {
          const lineNo = idx + 1
          const lineTags = tagsByLine.get(lineNo) ?? []
          const lineFindings = findingsByLine.get(lineNo) ?? []
          const isFocused = focusLine === lineNo
          const isSpecLine = lineText.trim().startsWith('// @')
          const isCommentLine = !isSpecLine && lineText.trim().startsWith('//')

          return (
            <div
              key={lineNo}
              ref={(el) => {
                lineRefs.current[lineNo] = el
              }}
              className={`group transition-colors ${
                isFocused
                  ? 'bg-cyan-500/15 ring-1 ring-inset ring-cyan-500/40'
                  : lineFindings.length > 0
                    ? 'bg-rose-500/[0.07]'
                    : lineTags.length > 0
                      ? 'bg-slate-800/[0.22]'
                      : 'hover:bg-slate-800/20'
              }`}
            >
              <div className="flex items-start px-2">
                <span className="w-11 shrink-0 select-none pr-3 text-right text-[11px] text-slate-600">
                  {lineNo}
                </span>
                <pre
                  className={`min-w-0 flex-1 whitespace-pre-wrap break-all pr-3 ${
                    isSpecLine
                      ? 'text-emerald-300'
                      : isCommentLine
                        ? 'text-slate-500'
                        : 'text-slate-200'
                  }`}
                >
                  {lineText || ' '}
                </pre>

                {lineTags.length > 0 && (
                  <div className="flex shrink-0 flex-wrap items-center justify-end gap-1 py-0.5 pr-2">
                    {lineTags.map((tag, ti) => (
                      <span
                        key={`${lineNo}-${ti}`}
                        onMouseEnter={() => setHoveredTag(tag)}
                        onMouseLeave={() => setHoveredTag(null)}
                        title={tag.tip}
                        className={`cursor-help rounded border px-1.5 py-0 text-[10px] font-semibold leading-5 ${
                          LAYER_META[tag.layer]?.pillClass ??
                          'border-slate-700 bg-slate-800 text-slate-300'
                        }`}
                      >
                        {tag.badge}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {/* Inline Security Finding Card directly beneath flagged line */}
              {lineFindings.length > 0 && (
                <div className="mx-12 my-1.5 space-y-1.5">
                  {lineFindings.map((f, fi) => (
                    <div
                      key={`${lineNo}-f-${fi}`}
                      className="rounded-lg border border-rose-500/40 bg-rose-950/35 px-3 py-2 font-sans text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={f.severity} />
                        <span className="font-mono text-[11px] font-bold text-rose-200">
                          {f.rule_id}
                        </span>
                        <span className="font-semibold text-white">{f.title}</span>
                      </div>
                      <p className="mt-1 text-slate-300">{f.detail}</p>
                      <p className="mt-1 text-[11px] text-emerald-300/90">
                        <span className="font-semibold">Fix:</span> {f.remediation}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}
