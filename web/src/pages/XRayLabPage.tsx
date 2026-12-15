import { useEffect, useState } from 'react'
import {
  AlertOctagon,
  Play,
  ScanSearch,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import { SeverityBadge } from '../components/Badges'
import { XRayCodeViewer } from '../components/XRayCodeViewer'
import { analyzeSource } from '../lib/api'
import type { XRayReport } from '../lib/types'

interface Preset {
  id: string
  label: string
  fileName: string
  badge: string
  code: string
}

const PRESETS: Preset[] = [
  {
    id: 'banker-leak',
    label: 'Vulnerable Banker Leak',
    fileName: 'vulnerable_vault.gno',
    badge: '4 Findings',
    code: `package vault

import (
	"chain"
	"chain/banker"
	"chain/runtime"
	"chain/runtime/unsafe"
)

// GNO-001: Persisting a banker handle in package state leaks realm spending authority!
var cachedBanker banker.Banker
var balances = map[address]int64{}
var history []string

// Withdraw demonstrates GNO-003 (missing IsUserCall) + GNO-004 (CEI violation) + GNO-005 (loop append).
func Withdraw(cur realm, amount int64, rounds int) {
	caller := cur.Previous().Address()
	bal := balances[caller]
	if amount <= 0 || bal < amount {
		panic("insufficient balance")
	}

	bk := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	// GNO-004: Sending coins BEFORE updating balances[caller] violates Checks-Effects-Interactions!
	bk.SendCoins(cur.Address(), caller, chain.Coins{{Denom: "ugnot", Amount: amount}})
	balances[caller] = bal - amount

	// GNO-005: Unbounded loop append triggers O(n^2) storage/gas amplification (#6613).
	for i := 0; i < rounds; i++ {
		history = append(history, caller.String())
	}
}

func Deposit(cur realm) {
	// GNO-002: Reading OriginSend without runtime.AssertOriginCall() exposes cross-realm phishing!
	sent := unsafe.OriginSend()
	balances[cur.Previous().Address()] += sent.AmountOf("ugnot")
}
`,
  },
  {
    id: 'origin-phish',
    label: 'OriginSend Phishing Trap',
    fileName: 'phishing_trap.gno',
    badge: 'Critical',
    code: `package swap

import (
	"chain/runtime/unsafe"
	"gno.land/p/nt/avl/v0"
)

var deposits = avl.NewTree()

// Cross-realm call from a malicious router can hijack the user's OriginSend()
// unless runtime.AssertOriginCall() + cur.Previous().IsUserCall() are enforced!
func QuickDeposit(cur realm, note string) int64 {
	caller := cur.Previous().Address()
	coins := unsafe.OriginSend()
	amt := coins.AmountOf("ugnot")

	// Closure capturing outer 'amt' variable (<~amt> in GnoVM IR)
	auditHook := func() int64 {
		return amt * 2
	}
	deposits.Set(caller.String(), auditHook())
	return amt
}
`,
  },
  {
    id: 'hackathon-bug-zoo',
    label: 'Hackathon Audit Suite',
    fileName: 'hackathon_pitfalls.gno',
    badge: 'GNO-006..011',
    code: `package badgeboard

import (
	"chain/banker"
	"strings"

	"gno.land/p/demo/tokens/grc721"
	"gno.land/p/nt/ufmt/v0"
)

// GNO-009: Exporting a mutable GRC721/GRC20 handle lets any external realm call Mint/Burn directly!
var BadgeToken = grc721.NewBasicNFT("CouncilBadge", "CBDG")
var latestBio string

// GNO-006 (missing cur.IsCurrent) + GNO-010 (non-payable coin trap) + GNO-011 (shadows builtin cap)
func UpdateBio(cur realm, bio string, cap int) {
	_ = cap
	_ = banker.NewReadonlyBanker()
	latestBio = bio
}

// GNO-008 (strings.Repeat subtraction panic on IDs > 6 chars) + GNO-011 (unsupported ufmt %06d & local cur)
func FormatBadgeID(seq string) string {
	cur := strings.Repeat("0", 6-len(seq)) + seq
	return ufmt.Sprintf("BADGE-%06d-%s", 7, cur)
}

// GNO-007: Unsanitized Render() lets user input inject <gno-button> or phishing Markdown!
func Render(path string) string {
	return "# Profile\n\n" + latestBio + "\n\n" + ufmt.Sprintf("path: %s", path)
}
`,
  },
  {
    id: 'verified-escrow',
    label: 'Verified Escrow (Clean)',
    fileName: 'verified_escrow.gno',
    badge: '0 Findings',
    code: `package escrow

import (
	"chain"
	"chain/banker"
	"chain/runtime"
	"chain/runtime/unsafe"
	"gno.land/p/nt/avl/v0"
)

var balances = avl.NewTree()
var totalEscrow int64

func assertCurrent(cur realm) {
	if !cur.IsCurrent() {
		panic("escrow: stale or forged realm handle")
	}
}

func assertNoCoins(cur realm) {
	if cur.Previous().IsUserCall() && len(unsafe.OriginSend()) > 0 {
		panic("escrow: non-payable call refuses attached coins")
	}
}

// @ requires amount > 0
// @ ensures totalEscrow == old(totalEscrow) + amount
// @ nopanic
func credit(who address, amount int64) int64 {
	prev := int64(0)
	if v := balances.Get(who.String()); v != nil {
		prev = v.(int64)
	}
	next := prev + amount
	balances.Set(who.String(), next)
	totalEscrow += amount
	return next
}

// Deposit enforces cur.IsCurrent() + AssertOriginCall + IsUserCall before reading OriginSend.
func Deposit(cur realm) int64 {
	assertCurrent(cur)
	runtime.AssertOriginCall()
	prev := cur.Previous()
	if !prev.IsUserCall() {
		panic("escrow: direct EOA call required")
	}
	sent := unsafe.OriginSend()
	amt := sent.AmountOf("ugnot")
	if amt <= 0 {
		panic("escrow: positive ugnot required")
	}
	return credit(prev.Address(), amt)
}

// @ requires amount > 0
// @ ensures totalEscrow >= 0
func Withdraw(cur realm, amount int64) {
	assertCurrent(cur)
	assertNoCoins(cur)
	prev := cur.Previous()
	if !prev.IsUserCall() {
		panic("escrow: direct EOA call required")
	}
	v := balances.Get(prev.Address().String())
	if v == nil || v.(int64) < amount || amount <= 0 {
		panic("escrow: insufficient balance")
	}
	// Effects strictly BEFORE SendCoins (CEI preserved)
	balances.Set(prev.Address().String(), v.(int64)-amount)
	totalEscrow -= amount

	bk := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	bk.SendCoins(cur.Address(), prev.Address(), chain.Coins{{Denom: "ugnot", Amount: amount}})
}
`,
  },
  {
    id: 'fpmm-math',
    label: 'FPMM Invariant Core',
    fileName: 'fpmm.gno',
    badge: 'gnoprove Specs',
    code: `package fpmm

// @ requires reserveIn > 0 && reserveOut > 0 && amountIn > 0
// @ requires feeBps >= 0 && feeBps < 10000
// @ ensures out >= 0 && out < reserveOut
// @ ensures (reserveIn + amountIn) * (reserveOut - out) >= reserveIn * reserveOut
// @ nopanic
func QuoteSwapOut(reserveIn, reserveOut, amountIn, feeBps int64) (out int64) {
	netIn := amountIn - (amountIn*feeBps)/10000
	if netIn <= 0 {
		return 0
	}
	num := netIn * reserveOut
	den := reserveIn + netIn
	out = num / den
	if out >= reserveOut {
		out = reserveOut - 1
	}
	return out
}
`,
  },
]

export function XRayLabPage() {
  const [selectedPreset, setSelectedPreset] = useState<string>(PRESETS[0].id)
  const [fileName, setFileName] = useState<string>(PRESETS[0].fileName)
  const [code, setCode] = useState<string>(PRESETS[0].code)
  const [report, setReport] = useState<XRayReport | null>(null)
  const [loading, setLoading] = useState<boolean>(false)
  const [error, setError] = useState<string | null>(null)
  const [focusLine, setFocusLine] = useState<number | null>(null)

  const runAnalysis = async (fn: string, src: string) => {
    setLoading(true)
    setError(null)
    try {
      const rep = await analyzeSource(fn, src)
      setReport(rep)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Static analysis failed')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    runAnalysis(PRESETS[0].fileName, PRESETS[0].code)
  }, [])

  const applyPreset = (p: Preset) => {
    setSelectedPreset(p.id)
    setFileName(p.fileName)
    setCode(p.code)
    setFocusLine(null)
    runAnalysis(p.fileName, p.code)
  }

  return (
    <div className="space-y-5">
      <section className="rounded-2xl border border-slate-800/90 bg-gradient-to-br from-[#0d1424] to-[#080d17] p-6">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-[11px] font-semibold text-cyan-300">
              PURE STATIC GO/AST PROJECTION · ZERO HOSTED CODE EXECUTION
            </div>
            <h1 className="mt-2.5 flex items-center gap-2 text-2xl font-bold text-white">
              <ScanSearch className="h-6 w-6 text-cyan-400" />
              Live GnoVM IR X-Ray &amp; Security Lab
            </h1>
            <p className="mt-1.5 max-w-3xl text-xs leading-relaxed text-slate-400">
              Paste any <code>.gno</code> contract to project its GnoVM persistence surface, closure captures (<code>&lt;~var&gt;</code>), crossing/banker boundaries, <code>// @</code> specification clauses, and static security alerts (<code>GNO-001</code>..<code>GNO-011</code>). Nothing is ever compiled or executed on the server.
            </p>
          </div>

          <button
            type="button"
            onClick={() => runAnalysis(fileName, code)}
            disabled={loading}
            className="inline-flex shrink-0 items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-500 px-5 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:brightness-110 disabled:opacity-50"
          >
            <Play className="h-4 w-4" />
            {loading ? 'Scanning…' : 'Run Static X-Ray'}
          </button>
        </div>

        {/* Preset Switcher */}
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-slate-400">
            <Sparkles className="h-3.5 w-3.5 text-cyan-400" /> Presets:
          </span>
          {PRESETS.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => applyPreset(p)}
              className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                selectedPreset === p.id
                  ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                  : 'border-slate-800 bg-slate-950/70 text-slate-400 hover:border-slate-700 hover:text-slate-200'
              }`}
            >
              <span>{p.label}</span>
              <span className="rounded bg-black/30 px-1.5 py-0.5 font-mono text-[10px]">
                {p.badge}
              </span>
            </button>
          ))}
        </div>
      </section>

      {/* Split Editor + Security Summary */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="space-y-3 xl:col-span-5">
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#0b101b]">
            <div className="flex items-center justify-between border-b border-slate-800 bg-[#0e1422] px-4 py-2.5">
              <input
                type="text"
                value={fileName}
                onChange={(e) => setFileName(e.target.value)}
                className="w-48 rounded border border-slate-700/80 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
              />
              <span className="text-[11px] text-slate-500">
                Editable .gno Buffer
              </span>
            </div>
            <textarea
              value={code}
              onChange={(e) => setCode(e.target.value)}
              spellCheck={false}
              rows={20}
              className="xray-scroll w-full resize-y bg-[#070a12] p-4 font-mono text-xs leading-6 text-slate-200 focus:outline-none"
            />
          </div>

          {error && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/15 p-3 text-xs text-rose-200">
              {error}
            </div>
          )}

          {/* Findings List */}
          {report && (
            <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-bold text-white">
                  Static Security Report
                </h2>
                {report.findings.length === 0 ? (
                  <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
                    <ShieldCheck className="h-3.5 w-3.5" /> Clean (0 alerts)
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-rose-200">
                    <AlertOctagon className="h-3.5 w-3.5" />{' '}
                    {report.findings.length} Findings
                  </span>
                )}
              </div>

              {report.findings.length === 0 ? (
                <p className="mt-2.5 text-xs text-slate-400">
                  All 11 GnoVM security rules (GNO-001 persisted banker, GNO-002 unguarded OriginSend, GNO-003 missing IsUserCall, GNO-004 CEI ordering, GNO-005 loop append amplification, GNO-006 missing cur.IsCurrent, GNO-007 unsanitized Render Markdown, GNO-008 strings.Repeat subtraction panic, GNO-009 exported token/NFT capability, GNO-010 non-payable coin trap, GNO-011 ufmt &amp; cur/cap portability traps) passed cleanly.
                </p>
              ) : (
                <div className="mt-3 space-y-2">
                  {report.findings.map((f, i) => (
                    <button
                      key={i}
                      type="button"
                      onClick={() => {
                        setFocusLine(null)
                        setTimeout(() => setFocusLine(f.line), 15)
                      }}
                      className="w-full rounded-lg border border-rose-500/35 bg-rose-950/25 p-3 text-left transition hover:border-rose-400"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={f.severity} />
                          <span className="font-mono text-xs font-bold text-rose-200">
                            {f.rule_id}
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-cyan-300">
                          Line {f.line} →
                        </span>
                      </div>
                      <div className="mt-1 text-xs font-semibold text-white">
                        {f.title}
                      </div>
                      <p className="mt-1 text-[11px] text-slate-400">
                        {f.detail}
                      </p>
                      <p className="mt-1 text-[11px] text-emerald-300/90">
                        Fix: {f.remediation}
                      </p>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Right: Live X-Ray Overlay Output */}
        <div className="xl:col-span-7">
          {report ? (
            <XRayCodeViewer
              sourceCode={code}
              fileName={report.file_name}
              xray={report}
              focusLine={focusLine}
            />
          ) : (
            <div className="rounded-xl border border-slate-800 bg-[#0b101b] p-12 text-center text-sm text-slate-500">
              Click “Run Static X-Ray” to inspect overlay layers.
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
