// Package analyzer performs pure static, read-only GnoVM IR X-Ray and security
// scanning over .gno source files using Go's standard go/parser and go/ast.
// Zero code is ever executed on the host ("no hosted execution" guarantee).
package analyzer

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"strings"
)

type PersistedVar struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Line    int    `json:"line"`
	Kind    string `json:"kind"` // "tree" | "pointer" | "slice" | "map" | "banker" | "value"
	Mutable bool   `json:"mutable"`
}

type ClosureCapture struct {
	VarName string `json:"var_name"`
	Line    int    `json:"line"`
	Func    string `json:"func"`
}

type CrossingSite struct {
	Kind string `json:"kind"` // "entrypoint" | "cross_call" | "banker_mint" | "origin_send"
	Name string `json:"name"`
	Line int    `json:"line"`
	Note string `json:"note"`
}

type SpecClause struct {
	Func   string `json:"func"`
	Kind   string `json:"kind"` // "requires" | "ensures" | "nopanic" | "decreases" | "invariant" | "preserves"
	Clause string `json:"clause"`
	Line   int    `json:"line"`
}

type SecurityFinding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"` // "CRITICAL" | "HIGH" | "MEDIUM" | "INFO"
	Title       string `json:"title"`
	Line        int    `json:"line"`
	Func        string `json:"func,omitempty"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
}

type LineTag struct {
	Line  int    `json:"line"`
	Layer string `json:"layer"` // "persisted" | "capture" | "crossing" | "spec" | "finding"
	Badge string `json:"badge"`
	Tone  string `json:"tone"` // "amber" | "violet" | "cyan" | "emerald" | "rose"
	Tip   string `json:"tip"`
}

type ExportedFunc struct {
	Name       string `json:"name"`
	Line       int    `json:"line"`
	IsCrossing bool   `json:"is_crossing"`
	HasSpec    bool   `json:"has_spec"`
	SpecCount  int    `json:"spec_count"`
}

type XRayReport struct {
	FileName        string            `json:"file_name"`
	PackageName     string            `json:"package_name"`
	SrcHash         string            `json:"src_hash"`
	LineCount       int               `json:"line_count"`
	Imports         []string          `json:"imports"`
	PersistedVars   []PersistedVar    `json:"persisted_vars"`
	ClosureCaptures []ClosureCapture  `json:"closure_captures"`
	CrossingSites   []CrossingSite    `json:"crossing_sites"`
	Specs           []SpecClause      `json:"specs"`
	ExportedFuncs   []ExportedFunc    `json:"exported_funcs"`
	Findings        []SecurityFinding `json:"findings"`
	LineTags        []LineTag         `json:"line_tags"`
	ParseError      string            `json:"parse_error,omitempty"`
}

// Analyze parses a single .gno source file and emits its IR X-Ray overlay projection
// plus static GnoVM security findings (GNO-001 through GNO-011).
func Analyze(fileName, src string) XRayReport {
	sum := sha256.Sum256([]byte(src))
	lines := strings.Split(src, "\n")
	rep := XRayReport{
		FileName:        fileName,
		SrcHash:         "sha256:" + hex.EncodeToString(sum[:]),
		LineCount:       len(lines),
		Imports:         []string{},
		PersistedVars:   []PersistedVar{},
		ClosureCaptures: []ClosureCapture{},
		CrossingSites:   []CrossingSite{},
		Specs:           []SpecClause{},
		ExportedFuncs:   []ExportedFunc{},
		Findings:        []SecurityFinding{},
		LineTags:        []LineTag{},
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, fileName, src, parser.ParseComments)
	if err != nil {
		rep.ParseError = err.Error()
		return rep
	}
	rep.PackageName = file.Name.Name
	isTestFile := strings.HasSuffix(fileName, "_test.gno")

	// 1. Imports
	hasCoinImports := false
	hasSanitizeImport := false
	for _, imp := range file.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		rep.Imports = append(rep.Imports, p)
		if p == "chain/banker" || p == "chain/runtime/unsafe" {
			hasCoinImports = true
		}
		if strings.Contains(p, "markdown/sanitize") || strings.Contains(p, "p/moul/md") {
			hasSanitizeImport = true
		}
	}

	// 2. Package-level persisted vars (+ GNO-001 persisted banker, GNO-009 exported token/NFT capability)
	pkgVars := map[string]bool{}
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			explicitType := exprString(vs.Type)
			for idx, ident := range vs.Names {
				if ident.Name == "_" {
					continue
				}
				typeStr := explicitType
				initStr := ""
				if idx < len(vs.Values) {
					initStr = inferInitType(vs.Values[idx])
				} else if len(vs.Values) > 0 {
					initStr = inferInitType(vs.Values[0])
				}
				if typeStr == "" {
					typeStr = initStr
				}
				kind := classifyVarKind(typeStr)
				line := fset.Position(ident.Pos()).Line
				pkgVars[ident.Name] = true
				rep.PersistedVars = append(rep.PersistedVars, PersistedVar{
					Name:    ident.Name,
					Type:    typeStr,
					Line:    line,
					Kind:    kind,
					Mutable: true,
				})
				rep.LineTags = append(rep.LineTags, LineTag{
					Line:  line,
					Layer: "persisted",
					Badge: "PERSIST:" + kind,
					Tone:  "amber",
					Tip:   fmt.Sprintf("Package global `%s` (%s) persists in realm Merkle state across transactions.", ident.Name, typeStr),
				})
				if kind == "banker" {
					rep.Findings = append(rep.Findings, SecurityFinding{
						RuleID:      "GNO-001",
						Severity:    "CRITICAL",
						Title:       "Persisted banker.Banker in package state",
						Line:        line,
						Detail:      fmt.Sprintf("Package variable `%s` holds a banker capability. Persisting a banker grants irrevocable spending authority that bypasses future pause/access checks.", ident.Name),
						Remediation: "Mint `banker.NewBanker(banker.BankerTypeRealmSend, cur)` locally right before SendCoins and never store it in package-level vars.",
					})
				} else if !isTestFile && ast.IsExported(ident.Name) && isDangerousExportedTokenVar(typeStr, initStr) {
					rep.Findings = append(rep.Findings, SecurityFinding{
						RuleID:      "GNO-009",
						Severity:    "HIGH",
						Title:       "Exported token/NFT ledger variable exposes direct Mint/Burn capability",
						Line:        line,
						Detail:      fmt.Sprintf("Exported package variable `%s` (%s) exposes a mutable GRC20/GRC721 token or PrivateLedger handle directly to external realms, allowing callers to bypass realm admin or soulbound guards.", ident.Name, typeStr),
						Remediation: "Make token/NFT/PrivateLedger globals unexported and expose only read-only `UserTeller` or guarded wrapper functions.",
					})
				}
			}
		}
	}

	// 2b. Pre-pass over same-file helper functions with transitive fixed-point propagation
	// so multi-hop guard helpers (e.g. assertAdmin -> assertCurrent + assertNoCoins)
	// are recognized without false positives.
	helperChecksCurrent := map[string]bool{}
	helperChecksOriginSend := map[string]bool{}
	helperSanitizes := map[string]bool{}
	helperCallees := map[string][]string{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || fn.Recv != nil {
			continue
		}
		fnName := fn.Name.Name
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			ce, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel := exprString(ce.Fun)
			if strings.HasSuffix(sel, ".IsCurrent") {
				helperChecksCurrent[fnName] = true
			}
			if strings.HasSuffix(sel, ".OriginSend") {
				helperChecksOriginSend[fnName] = true
			}
			lowSel := strings.ToLower(sel)
			if strings.Contains(lowSel, "sanitize") || strings.Contains(lowSel, "escape") {
				helperSanitizes[fnName] = true
			}
			if id, ok := ce.Fun.(*ast.Ident); ok {
				helperCallees[fnName] = append(helperCallees[fnName], id.Name)
			}
			return true
		})
	}
	for changed := true; changed; {
		changed = false
		for caller, callees := range helperCallees {
			for _, callee := range callees {
				if helperChecksCurrent[callee] && !helperChecksCurrent[caller] {
					helperChecksCurrent[caller] = true
					changed = true
				}
				if helperChecksOriginSend[callee] && !helperChecksOriginSend[caller] {
					helperChecksOriginSend[caller] = true
					changed = true
				}
				if helperSanitizes[callee] && !helperSanitizes[caller] {
					helperSanitizes[caller] = true
					changed = true
				}
			}
		}
	}

	// 3. Extract inline gnoprove // @ specs mapped to functions
	specByFunc := map[string]int{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		fnName := fn.Name.Name
		if fn.Doc != nil {
			for _, cg := range fn.Doc.List {
				txt := strings.TrimSpace(strings.TrimPrefix(cg.Text, "//"))
				if !strings.HasPrefix(txt, "@") {
					continue
				}
				clause := strings.TrimSpace(strings.TrimPrefix(txt, "@"))
				kind := parseSpecKind(clause)
				line := fset.Position(cg.Pos()).Line
				rep.Specs = append(rep.Specs, SpecClause{
					Func:   fnName,
					Kind:   kind,
					Clause: clause,
					Line:   line,
				})
				specByFunc[fnName]++
				rep.LineTags = append(rep.LineTags, LineTag{
					Line:  line,
					Layer: "spec",
					Badge: "@ " + kind,
					Tone:  "emerald",
					Tip:   fmt.Sprintf("gnoprove specification clause on `%s`: %s", fnName, clause),
				})
			}
		}
	}

	// Track file-level Render() sanitization for GNO-007
	hasRenderExport := false
	renderExportLine := 0
	renderHasSanitizeCall := hasSanitizeImport
	firstUnsanitizedRenderLine := 0
	firstUnsanitizedRenderFunc := ""

	// 4. Walk every function declaration for crossing sites, captures, and GnoVM security rules
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		fnName := fn.Name.Name
		fnLine := fset.Position(fn.Pos()).Line
		isCrossing := hasRealmFirstParam(fn)

		if ast.IsExported(fnName) && fn.Recv == nil {
			rep.ExportedFuncs = append(rep.ExportedFuncs, ExportedFunc{
				Name:       fnName,
				Line:       fnLine,
				IsCrossing: isCrossing,
				HasSpec:    specByFunc[fnName] > 0,
				SpecCount:  specByFunc[fnName],
			})
			if fnName == "Render" {
				hasRenderExport = true
				renderExportLine = fnLine
			}
		}

		if isCrossing {
			rep.CrossingSites = append(rep.CrossingSites, CrossingSite{
				Kind: "entrypoint",
				Name: fnName,
				Line: fnLine,
				Note: "Crossing realm entrypoint (`cur realm`)",
			})
			rep.LineTags = append(rep.LineTags, LineTag{
				Line:  fnLine,
				Layer: "crossing",
				Badge: "CROSS ENTRY",
				Tone:  "cyan",
				Tip:   fmt.Sprintf("`%s(cur realm, ...)` crosses into this realm's storage boundary.", fnName),
			})
		}

		// GNO-011 (part A): Check parameter names for Gno reserved/builtin shadowing (`cap`, misplaced `cur`)
		if !isTestFile && fn.Type.Params != nil {
			for pIdx, field := range fn.Type.Params.List {
				for _, pname := range field.Names {
					pLine := fset.Position(pname.Pos()).Line
					if pname.Name == "cap" {
						rep.Findings = append(rep.Findings, SecurityFinding{
							RuleID:      "GNO-011",
							Severity:    "MEDIUM",
							Title:       "Parameter shadows builtin identifier `cap`",
							Line:        pLine,
							Func:        fnName,
							Detail:      fmt.Sprintf("`%s` names a parameter `cap`, shadowing the Go/Gno builtin `cap()` and breaking strict GnoVM builds.", fnName),
							Remediation: "Rename the parameter (e.g., `limit`, `maxCap`, `capacity`).",
						})
					} else if pname.Name == "cur" && !(pIdx == 0 && exprString(field.Type) == "realm") {
						rep.Findings = append(rep.Findings, SecurityFinding{
							RuleID:      "GNO-011",
							Severity:    "MEDIUM",
							Title:       "Non-realm parameter named `cur` risks GnoVM v1.8.1/develop collision",
							Line:        pLine,
							Func:        fnName,
							Detail:      fmt.Sprintf("`%s` declares a non-realm parameter named `cur`, which collides with crossing-realm conventions across GnoVM versions.", fnName),
							Remediation: "Reserve `cur` strictly for the leading `cur realm` parameter; rename this parameter (e.g., `current`, `curr`).",
						})
					}
				}
			}
		}

		if fn.Body == nil {
			continue
		}

		// Collect local names declared in function header + body for closure capture detection
		localDecls := collectLocals(fn)
		hasAssertOrigin := false
		hasIsUserCall := false
		hasCurrentCheck := false
		hasCoinGuard := false
		var originSendLines []int
		var originCallerLines []int
		var hasStateWrite bool

		isRenderFn := fn.Recv == nil && (fnName == "Render" || strings.HasPrefix(fnName, "render"))

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				selStr := exprString(x.Fun)
				lowSel := strings.ToLower(selStr)
				line := fset.Position(x.Pos()).Line
				switch {
				case selStr == "cross":
					rep.CrossingSites = append(rep.CrossingSites, CrossingSite{
						Kind: "cross_call",
						Name: fnName,
						Line: line,
						Note: "Cross-realm boundary call `cross(cur)`",
					})
					rep.LineTags = append(rep.LineTags, LineTag{
						Line:  line,
						Layer: "crossing",
						Badge: "cross(cur)",
						Tone:  "cyan",
						Tip:   "Explicit cross-realm transition: callee receives caller's realm identity.",
					})
				case selStr == "banker.NewBanker":
					rep.CrossingSites = append(rep.CrossingSites, CrossingSite{
						Kind: "banker_mint",
						Name: fnName,
						Line: line,
						Note: "Mints Banker spending capability",
					})
					rep.LineTags = append(rep.LineTags, LineTag{
						Line:  line,
						Layer: "crossing",
						Badge: "BANKER MINT",
						Tone:  "cyan",
						Tip:   "Mints coin-spending authority bound to current realm; must stay local to this tx.",
					})
				case strings.HasSuffix(selStr, ".AssertOriginCall"):
					hasAssertOrigin = true
				case strings.HasSuffix(selStr, ".IsUserCall"):
					hasIsUserCall = true
				case strings.HasSuffix(selStr, ".IsCurrent"):
					hasCurrentCheck = true
				case strings.HasSuffix(selStr, ".OriginSend"):
					hasCoinGuard = true
					originSendLines = append(originSendLines, line)
					rep.CrossingSites = append(rep.CrossingSites, CrossingSite{
						Kind: "origin_send",
						Name: fnName,
						Line: line,
						Note: "Reads tx-root OriginSend envelope",
					})
					rep.LineTags = append(rep.LineTags, LineTag{
						Line:  line,
						Layer: "crossing",
						Badge: "ORIGIN SEND",
						Tone:  "cyan",
						Tip:   "Reads tx-root coin envelope; requires AssertOriginCall() + IsUserCall() to prevent TOCTOU phishing.",
					})
				case strings.HasSuffix(selStr, ".OriginCaller"):
					originCallerLines = append(originCallerLines, line)
				}

				// Recognize same-file or cross-file helper guards for GNO-006 & GNO-010
				if helperChecksCurrent[selStr] ||
					strings.Contains(lowSel, "assertcurrent") ||
					strings.Contains(lowSel, "requirecurrent") ||
					strings.Contains(lowSel, "checkcurrent") {
					hasCurrentCheck = true
				}
				if helperChecksOriginSend[selStr] ||
					strings.Contains(lowSel, "nocoins") ||
					strings.Contains(lowSel, "nosend") ||
					strings.Contains(lowSel, "exactugnot") ||
					strings.Contains(lowSel, "requireugnot") ||
					strings.Contains(lowSel, "assertcoins") ||
					strings.Contains(lowSel, "checkcoins") {
					hasCoinGuard = true
				}

				// GNO-008: strings.Repeat(..., N - len(...)) negative count panic risk
				if !isTestFile && selStr == "strings.Repeat" && len(x.Args) == 2 {
					if isSubtractionExpr(x.Args[1]) {
						rep.Findings = append(rep.Findings, SecurityFinding{
							RuleID:      "GNO-008",
							Severity:    "MEDIUM",
							Title:       "Unclamped subtraction in strings.Repeat() risks negative-count panic",
							Line:        line,
							Func:        fnName,
							Detail:      fmt.Sprintf("`%s` passes a subtraction expression directly into `strings.Repeat`. Once the subtracted value exceeds the target width, GnoVM panics with `strings: negative Repeat count`.", fnName),
							Remediation: "Clamp the repeat count (`if pad > 0 { ... }`) or use a padding loop (`for len(s) < width { s = \"0\" + s }`).",
						})
					}
				}

				// GNO-011 (part B): Unsupported Go format verbs passed to ufmt.*
				if !isTestFile && isUfmtFormatCall(selStr) {
					argIdx := 0
					if selStr == "ufmt.Fprintf" {
						argIdx = 1
					}
					if argIdx < len(x.Args) {
						if lit, ok := x.Args[argIdx].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							if unquoted, err := strconv.Unquote(lit.Value); err == nil {
								if badVerb := findUnsupportedUfmtVerb(unquoted); badVerb != "" {
									rep.Findings = append(rep.Findings, SecurityFinding{
										RuleID:      "GNO-011",
										Severity:    "MEDIUM",
										Title:       "Unsupported format verb in ufmt call",
										Line:        line,
										Func:        fnName,
										Detail:      fmt.Sprintf("`%s` passes `%s` to `%s`, which is unsupported by `p/nt/ufmt/v0` (no width/precision/float verbs) and produces corrupted `%%!`-style output on GnoVM.", fnName, badVerb, selStr),
										Remediation: "Use only ufmt-supported verbs (`%s`, `%d`, `%t`, `%v`, `%q`, `%T`, `%x`, `%X`, `%c`, `%U`, `%e`) and format fixed-width padding or decimals with integer arithmetic.",
									})
								}
							}
						}
					}
				}

				// GNO-007 helper tracking inside Render / render*
				if !isTestFile && isRenderFn {
					if helperSanitizes[selStr] || strings.Contains(lowSel, "sanitize") || strings.Contains(lowSel, "escape") {
						renderHasSanitizeCall = true
					}
					if !renderHasSanitizeCall && firstUnsanitizedRenderLine == 0 {
						if isUfmtFormatCall(selStr) && len(x.Args) >= 2 {
							if lit, ok := x.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
								if unquoted, err := strconv.Unquote(lit.Value); err == nil &&
									(strings.Contains(unquoted, "%s") || strings.Contains(unquoted, "%v") || strings.Contains(unquoted, "%q")) {
									firstUnsanitizedRenderLine = line
									firstUnsanitizedRenderFunc = fnName
								}
							}
						} else if strings.HasSuffix(selStr, ".WriteString") && len(x.Args) == 1 && hasDynamicStringExpr(x.Args[0]) {
							firstUnsanitizedRenderLine = line
							firstUnsanitizedRenderFunc = fnName
						}
					}
				}

			case *ast.ReturnStmt:
				if !isTestFile && isRenderFn && !renderHasSanitizeCall && firstUnsanitizedRenderLine == 0 {
					for _, res := range x.Results {
						if hasDynamicStringConcat(res) {
							firstUnsanitizedRenderLine = fset.Position(x.Pos()).Line
							firstUnsanitizedRenderFunc = fnName
							break
						}
					}
				}

			case *ast.AssignStmt:
				line := fset.Position(x.Pos()).Line
				for i, lhs := range x.Lhs {
					if !isTestFile && x.Tok == token.DEFINE {
						if id, ok := lhs.(*ast.Ident); ok {
							if id.Name == "cap" {
								rep.Findings = append(rep.Findings, SecurityFinding{
									RuleID:      "GNO-011",
									Severity:    "MEDIUM",
									Title:       "Local variable shadows builtin identifier `cap`",
									Line:        line,
									Func:        fnName,
									Detail:      fmt.Sprintf("`%s` defines local variable `cap`, shadowing the builtin `cap()`.", fnName),
									Remediation: "Rename the local variable (e.g., `limit`, `maxCap`).",
								})
							} else if id.Name == "cur" {
								rep.Findings = append(rep.Findings, SecurityFinding{
									RuleID:      "GNO-011",
									Severity:    "MEDIUM",
									Title:       "Local variable named `cur` risks GnoVM v1.8.1/develop collision",
									Line:        line,
									Func:        fnName,
									Detail:      fmt.Sprintf("`%s` defines a local variable named `cur`, which causes compiler errors or realm-handle shadowing across GnoVM versions.", fnName),
									Remediation: "Rename the local variable (e.g., `current`, `curr`).",
								})
							}
						}
					}
					lhsName := rootIdentName(lhs)
					if pkgVars[lhsName] {
						hasStateWrite = true
						if i < len(x.Rhs) && strings.Contains(exprString(x.Rhs[i]), "banker.NewBanker") {
							rep.Findings = append(rep.Findings, SecurityFinding{
								RuleID:      "GNO-001",
								Severity:    "CRITICAL",
								Title:       "Assigning NewBanker into persisted package global",
								Line:        line,
								Func:        fnName,
								Detail:      fmt.Sprintf("`%s` stores a minted Banker into package global `%s`, creating an irrevocable spending capability.", fnName, lhsName),
								Remediation: "Keep Banker strictly in a local variable and discard it before returning.",
							})
						}
					}
				}

			case *ast.ValueSpec:
				if !isTestFile {
					for _, id := range x.Names {
						vLine := fset.Position(id.Pos()).Line
						if id.Name == "cap" {
							rep.Findings = append(rep.Findings, SecurityFinding{
								RuleID:      "GNO-011",
								Severity:    "MEDIUM",
								Title:       "Local variable shadows builtin identifier `cap`",
								Line:        vLine,
								Func:        fnName,
								Detail:      fmt.Sprintf("`%s` declares local variable `cap`, shadowing the builtin `cap()`.", fnName),
								Remediation: "Rename the local variable (e.g., `limit`, `maxCap`).",
							})
						} else if id.Name == "cur" {
							rep.Findings = append(rep.Findings, SecurityFinding{
								RuleID:      "GNO-011",
								Severity:    "MEDIUM",
								Title:       "Local variable named `cur` risks GnoVM v1.8.1/develop collision",
								Line:        vLine,
								Func:        fnName,
								Detail:      fmt.Sprintf("`%s` declares a local variable named `cur`, which collides with crossing-realm conventions across GnoVM versions.", fnName),
								Remediation: "Rename the local variable (e.g., `current`, `curr`).",
							})
						}
					}
				}

			case *ast.FuncLit:
				// Detect outer local variables captured by closure -> GnoVM <~name> heap box!
				innerParams := collectFuncLitParams(x)
				seen := map[string]bool{}
				ast.Inspect(x.Body, func(cn ast.Node) bool {
					id, ok := cn.(*ast.Ident)
					if !ok || seen[id.Name] || innerParams[id.Name] || pkgVars[id.Name] {
						return true
					}
					if localDecls[id.Name] {
						seen[id.Name] = true
						cLine := fset.Position(id.Pos()).Line
						rep.ClosureCaptures = append(rep.ClosureCaptures, ClosureCapture{
							VarName: id.Name,
							Line:    cLine,
							Func:    fnName,
						})
						rep.LineTags = append(rep.LineTags, LineTag{
							Line:  cLine,
							Layer: "capture",
							Badge: "<~" + id.Name + ">",
							Tone:  "violet",
							Tip:   fmt.Sprintf("Heap-captured closure binding `<~%s>` inside `%s` (GnoVM HeapItem allocation).", id.Name, fnName),
						})
					}
					return true
				})

			case *ast.ForStmt, *ast.RangeStmt:
				// Detect append() inside loop (GnoVM #6613 quadratic growth awareness)
				ast.Inspect(x, func(ln ast.Node) bool {
					ce, ok := ln.(*ast.CallExpr)
					if !ok {
						return true
					}
					if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "append" {
						aLine := fset.Position(ce.Pos()).Line
						rep.Findings = append(rep.Findings, SecurityFinding{
							RuleID:      "GNO-005",
							Severity:    "MEDIUM",
							Title:       "Loop append() subject to GnoVM slice-growth gas amplification",
							Line:        aLine,
							Func:        fnName,
							Detail:      fmt.Sprintf("`%s` grows a slice via `append` inside a loop. On GnoVM (issue #6613), unpreallocated slice growth can incur O(n^2) gas.", fnName),
							Remediation: "Pre-allocate with `make([]T, 0, cap)` when length is known, or store unbounded collections in `p/nt/avl/v0`.",
						})
						return false
					}
					return true
				})
			}
			return true
		})

		// Emit OriginSend / OriginCaller findings for this function (skipping internal helpers if clearly named require*/assert*)
		for _, line := range originSendLines {
			if !hasAssertOrigin && !strings.HasPrefix(fnName, "require") && !strings.HasPrefix(fnName, "assert") {
				rep.Findings = append(rep.Findings, SecurityFinding{
					RuleID:      "GNO-002",
					Severity:    "CRITICAL",
					Title:       "unsafe.OriginSend() without runtime.AssertOriginCall()",
					Line:        line,
					Func:        fnName,
					Detail:      fmt.Sprintf("`%s` reads `OriginSend()` without calling `runtime.AssertOriginCall()`. A malicious intermediate realm could trigger TOCTOU payment phishing.", fnName),
					Remediation: "Call `runtime.AssertOriginCall()` directly in the exported entrypoint and check `cur.Previous().IsUserCall()`.",
				})
			}
			if !hasIsUserCall && !strings.HasPrefix(fnName, "require") && !strings.HasPrefix(fnName, "assert") {
				rep.Findings = append(rep.Findings, SecurityFinding{
					RuleID:      "GNO-003",
					Severity:    "HIGH",
					Title:       "OriginSend() without explicit cur.Previous().IsUserCall() guard",
					Line:        line,
					Func:        fnName,
					Detail:      fmt.Sprintf("`%s` reads `OriginSend()` without verifying `cur.Previous().IsUserCall()`, which rejects ephemeral `maketx run` realms.", fnName),
					Remediation: "Verify `if !cur.Previous().IsUserCall() { panic(...) }` before trusting attached coins.",
				})
			}
		}
		for _, line := range originCallerLines {
			if !hasAssertOrigin {
				rep.Findings = append(rep.Findings, SecurityFinding{
					RuleID:      "GNO-002",
					Severity:    "HIGH",
					Title:       "unsafe.OriginCaller() used without runtime.AssertOriginCall()",
					Line:        line,
					Func:        fnName,
					Detail:      fmt.Sprintf("`%s` relies on `OriginCaller()` (tx.origin) without asserting a direct origin call.", fnName),
					Remediation: "Prefer `cur.Previous().Address()` for caller auth, or pair `OriginCaller()` with `runtime.AssertOriginCall()`.",
				})
			}
		}
		if sendLine, writeLine := findCEIViolation(fn.Body.List, pkgVars, fset); sendLine > 0 && writeLine > 0 {
			rep.Findings = append(rep.Findings, SecurityFinding{
				RuleID:      "GNO-004",
				Severity:    "HIGH",
				Title:       "State mutation after SendCoins (Checks-Effects-Interactions violation)",
				Line:        writeLine,
				Func:        fnName,
				Detail:      fmt.Sprintf("`%s` mutates package state at line %d after calling `SendCoins` at line %d.", fnName, writeLine, sendLine),
				Remediation: "Update all balances, flags, and accounting totals strictly BEFORE calling `SendCoins`.",
			})
		}

		// GNO-006: Exported crossing entrypoint missing cur.IsCurrent()
		if !isTestFile && ast.IsExported(fnName) && fn.Recv == nil && isCrossing && !hasCurrentCheck {
			rep.Findings = append(rep.Findings, SecurityFinding{
				RuleID:      "GNO-006",
				Severity:    "HIGH",
				Title:       "Crossing entrypoint missing cur.IsCurrent() validation",
				Line:        fnLine,
				Func:        fnName,
				Detail:      fmt.Sprintf("Exported crossing function `%s(cur realm, ...)` never verifies `cur.IsCurrent()`, leaving it exposed to stale or forged realm handles.", fnName),
				Remediation: "Call `if !cur.IsCurrent() { panic(...) }` (or a shared `assertCurrent(cur)` helper) at the start of every exported crossing function.",
			})
		}

		// GNO-010: Non-payable crossing function in coin-handling realm lacks attached-coin guard
		if !isTestFile && hasCoinImports && ast.IsExported(fnName) && fn.Recv == nil && isCrossing && !hasCoinGuard {
			rep.Findings = append(rep.Findings, SecurityFinding{
				RuleID:      "GNO-010",
				Severity:    "MEDIUM",
				Title:       "Non-payable crossing function does not reject accidentally attached coins",
				Line:        fnLine,
				Func:        fnName,
				Detail:      fmt.Sprintf("`%s` is an exported crossing function in a coin-handling realm but never inspects `OriginSend()`. Coins accidentally attached via `-send` become permanently trapped in the realm balance.", fnName),
				Remediation: "Add an `assertNoCoins(cur)` guard (`if cur.Previous().IsUserCall() && len(unsafe.OriginSend()) > 0 { panic(...) }`) to every non-payable entrypoint.",
			})
		}

		_ = hasStateWrite
	}

	// Emit GNO-007 once per file if Render() outputs dynamic Markdown without sanitization
	if !isTestFile && hasRenderExport && !renderHasSanitizeCall && firstUnsanitizedRenderLine > 0 {
		line := firstUnsanitizedRenderLine
		if line == 0 {
			line = renderExportLine
		}
		fnName := firstUnsanitizedRenderFunc
		if fnName == "" {
			fnName = "Render"
		}
		rep.Findings = append(rep.Findings, SecurityFinding{
			RuleID:      "GNO-007",
			Severity:    "HIGH",
			Title:       "Unsanitized Render() Markdown interpolation (injection / spoofing risk)",
			Line:        line,
			Func:        fnName,
			Detail:      fmt.Sprintf("`%s` interpolates dynamic strings into gnoweb Markdown without importing `gno.land/p/nt/markdown/sanitize/v0` or calling a sanitizer, enabling `<gno-button>` spoofing, table breakouts, or phishing links.", fnName),
			Remediation: "Import `gno.land/p/nt/markdown/sanitize/v0` and wrap untrusted strings with `sanitize.TableCell`, `sanitize.InlineText`, `sanitize.InlineCode`, `sanitize.Block`, or `sanitize.URL`.",
		})
	}

	// Attach finding overlays to LineTags
	for _, f := range rep.Findings {
		tone := "amber"
		if f.Severity == "CRITICAL" || f.Severity == "HIGH" {
			tone = "rose"
		}
		rep.LineTags = append(rep.LineTags, LineTag{
			Line:  f.Line,
			Layer: "finding",
			Badge: f.RuleID + " " + f.Severity,
			Tone:  tone,
			Tip:   f.Title + ": " + f.Detail,
		})
	}

	sort.Slice(rep.LineTags, func(i, j int) bool {
		if rep.LineTags[i].Line != rep.LineTags[j].Line {
			return rep.LineTags[i].Line < rep.LineTags[j].Line
		}
		return rep.LineTags[i].Layer < rep.LineTags[j].Layer
	})
	return rep
}

func findCEIViolation(stmts []ast.Stmt, pkgVars map[string]bool, fset *token.FileSet) (int, int) {
	seenSend := 0
	for _, st := range stmts {
		if seenSend > 0 {
			if wLine := firstPkgWriteInNode(st, pkgVars, fset); wLine > 0 {
				return seenSend, wLine
			}
		}
		switch x := st.(type) {
		case *ast.BlockStmt:
			if s, w := findCEIViolation(x.List, pkgVars, fset); w > 0 {
				return s, w
			}
		case *ast.IfStmt:
			if s, w := findCEIViolation(x.Body.List, pkgVars, fset); w > 0 {
				return s, w
			}
			if x.Else != nil {
				switch eb := x.Else.(type) {
				case *ast.BlockStmt:
					if s, w := findCEIViolation(eb.List, pkgVars, fset); w > 0 {
						return s, w
					}
				case *ast.IfStmt:
					if s, w := findCEIViolation([]ast.Stmt{eb}, pkgVars, fset); w > 0 {
						return s, w
					}
				}
			}
		case *ast.SwitchStmt:
			for _, cc := range x.Body.List {
				if clause, ok := cc.(*ast.CaseClause); ok {
					if s, w := findCEIViolation(clause.Body, pkgVars, fset); w > 0 {
						return s, w
					}
				}
			}
		case *ast.ForStmt:
			if s, w := findCEIViolation(x.Body.List, pkgVars, fset); w > 0 {
				return s, w
			}
		case *ast.RangeStmt:
			if s, w := findCEIViolation(x.Body.List, pkgVars, fset); w > 0 {
				return s, w
			}
		}
		if seenSend == 0 {
			if sLine := firstSendCoinsInNode(st, fset); sLine > 0 {
				seenSend = sLine
			}
		}
	}
	return 0, 0
}

func firstSendCoinsInNode(node ast.Node, fset *token.FileSet) int {
	found := 0
	ast.Inspect(node, func(n ast.Node) bool {
		if found > 0 {
			return false
		}
		if ce, ok := n.(*ast.CallExpr); ok && strings.HasSuffix(exprString(ce.Fun), ".SendCoins") {
			found = fset.Position(ce.Pos()).Line
			return false
		}
		return true
	})
	return found
}

func firstPkgWriteInNode(node ast.Node, pkgVars map[string]bool, fset *token.FileSet) int {
	found := 0
	ast.Inspect(node, func(n ast.Node) bool {
		if found > 0 {
			return false
		}
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if pkgVars[rootIdentName(lhs)] {
					found = fset.Position(x.Pos()).Line
					return false
				}
			}
		case *ast.IncDecStmt:
			if pkgVars[rootIdentName(x.X)] {
				found = fset.Position(x.Pos()).Line
				return false
			}
		}
		return true
	})
	return found
}

func isDangerousExportedTokenVar(typeStr, initStr string) bool {
	combined := strings.ToLower(typeStr + " " + initStr)
	if strings.Contains(combined, "userteller") || strings.Contains(combined, "readonly") {
		return false
	}
	patterns := []string{
		"privateledger",
		"grc20.newtoken",
		"*grc20.token",
		"grc721.new",
		"*grc721.",
		"grc721.igrc721",
	}
	for _, p := range patterns {
		if strings.Contains(combined, p) {
			return true
		}
	}
	return false
}

func isSubtractionExpr(e ast.Expr) bool {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			break
		}
		e = p.X
	}
	bin, ok := e.(*ast.BinaryExpr)
	return ok && bin.Op == token.SUB
}

func isUfmtFormatCall(sel string) bool {
	return sel == "ufmt.Sprintf" || sel == "ufmt.Errorf" || sel == "ufmt.Printf" || sel == "ufmt.Fprintf"
}

func findUnsupportedUfmtVerb(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+1 >= len(s) {
			break
		}
		next := s[i+1]
		if next == '%' {
			i++
			continue
		}
		// Width, precision, or Go flags (%06d, %.2f, %+v, %#v, %-8s, etc.) are unsupported in ufmt.
		if (next >= '0' && next <= '9') || next == '.' || next == '+' || next == '-' || next == '#' || next == ' ' || next == '*' {
			end := i + 2
			for end < len(s) && ((s[end] >= '0' && s[end] <= '9') || s[end] == '.' || s[end] == '+' || s[end] == '-' || s[end] == '#' || s[end] == '*') {
				end++
			}
			if end < len(s) {
				end++
			}
			return s[i:end]
		}
		switch next {
		case 's', 'd', 't', 'v', 'q', 'T', 'x', 'X', 'c', 'U', 'e':
			i++
		default:
			return s[i : i+2]
		}
	}
	return ""
}

func hasDynamicStringExpr(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return false
	case *ast.CallExpr:
		sel := exprString(x.Fun)
		if isUfmtFormatCall(sel) {
			// ufmt.Sprintf is checked separately for %s/%v/%q
			return false
		}
		if strings.HasPrefix(sel, "render") || strings.HasSuffix(sel, ".String") {
			return false
		}
		return true
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return hasDynamicStringExpr(x.X) || hasDynamicStringExpr(x.Y)
		}
		return false
	case *ast.Ident, *ast.SelectorExpr, *ast.IndexExpr:
		return true
	default:
		return false
	}
}

func hasDynamicStringConcat(e ast.Expr) bool {
	bin, ok := e.(*ast.BinaryExpr)
	if !ok || bin.Op != token.ADD {
		return false
	}
	return hasDynamicStringExpr(bin.X) || hasDynamicStringExpr(bin.Y)
}

func hasRealmFirstParam(fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil || len(fn.Type.Params.List) == 0 {
		return false
	}
	return exprString(fn.Type.Params.List[0].Type) == "realm"
}

func parseSpecKind(clause string) string {
	fields := strings.Fields(clause)
	if len(fields) == 0 {
		return "spec"
	}
	switch fields[0] {
	case "requires", "ensures", "nopanic", "decreases", "invariant", "preserves", "modifies", "pure":
		return fields[0]
	default:
		return "spec"
	}
}

func classifyVarKind(typeStr string) string {
	low := strings.ToLower(typeStr)
	switch {
	case strings.Contains(low, "banker"):
		return "banker"
	case strings.Contains(low, "avl.tree") || strings.Contains(low, "newtree"):
		return "tree"
	case strings.HasPrefix(typeStr, "[]"):
		return "slice"
	case strings.HasPrefix(typeStr, "map["):
		return "map"
	case strings.HasPrefix(typeStr, "*") || strings.Contains(low, "ownable.new"):
		return "pointer"
	default:
		return "value"
	}
}

func inferInitType(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.CallExpr:
		return exprString(x.Fun) + "(...)"
	case *ast.UnaryExpr:
		return x.Op.String() + exprString(x.X)
	case *ast.CompositeLit:
		return exprString(x.Type)
	default:
		return exprString(e)
	}
}

func rootIdentName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return rootIdentName(x.X)
	case *ast.IndexExpr:
		return rootIdentName(x.X)
	default:
		return ""
	}
}

func exprString(e ast.Expr) string {
	if e == nil {
		return ""
	}
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprString(x.X) + "." + x.Sel.Name
	case *ast.StarExpr:
		return "*" + exprString(x.X)
	case *ast.ArrayType:
		return "[]" + exprString(x.Elt)
	case *ast.MapType:
		return "map[" + exprString(x.Key) + "]" + exprString(x.Value)
	case *ast.CallExpr:
		return exprString(x.Fun) + "(...)"
	case *ast.BasicLit:
		return x.Value
	default:
		return fmt.Sprintf("%T", e)
	}
}

func collectLocals(fn *ast.FuncDecl) map[string]bool {
	out := map[string]bool{}
	if fn.Type.Params != nil {
		for _, f := range fn.Type.Params.List {
			for _, n := range f.Names {
				out[n.Name] = true
			}
		}
	}
	if fn.Body != nil {
		for _, st := range fn.Body.List {
			if as, ok := st.(*ast.AssignStmt); ok && as.Tok == token.DEFINE {
				for _, l := range as.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						out[id.Name] = true
					}
				}
			}
		}
	}
	return out
}

func collectFuncLitParams(fl *ast.FuncLit) map[string]bool {
	out := map[string]bool{}
	if fl.Type.Params != nil {
		for _, f := range fl.Type.Params.List {
			for _, n := range f.Names {
				out[n.Name] = true
			}
		}
	}
	return out
}
