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
// plus static GnoVM security findings.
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

	// 1. Imports
	for _, imp := range file.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		rep.Imports = append(rep.Imports, p)
	}

	// 2. Package-level persisted vars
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
			typeStr := exprString(vs.Type)
			if typeStr == "" && len(vs.Values) > 0 {
				typeStr = inferInitType(vs.Values[0])
			}
			kind := classifyVarKind(typeStr)
			for _, ident := range vs.Names {
				if ident.Name == "_" {
					continue
				}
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

		if fn.Body == nil {
			continue
		}

		// Collect local names declared in function header + body for closure capture detection
		localDecls := collectLocals(fn)
		hasAssertOrigin := false
		hasIsUserCall := false
		var originSendLines []int
		var originCallerLines []int
		var sendCoinsLine int
		var firstStateWriteAfterSend int
		var hasStateWrite bool

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				selStr := exprString(x.Fun)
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
				case strings.HasSuffix(selStr, ".OriginSend"):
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
				case strings.HasSuffix(selStr, ".SendCoins"):
					if sendCoinsLine == 0 {
						sendCoinsLine = line
					}
				}

			case *ast.AssignStmt:
				line := fset.Position(x.Pos()).Line
				for i, lhs := range x.Lhs {
					lhsName := rootIdentName(lhs)
					if pkgVars[lhsName] {
						hasStateWrite = true
						if sendCoinsLine > 0 && line > sendCoinsLine && firstStateWriteAfterSend == 0 {
							firstStateWriteAfterSend = line
						}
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

		// Emit OriginSend / OriginCaller findings for this function (skipping internal helpers if clearly named require*)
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
		if sendCoinsLine > 0 && firstStateWriteAfterSend > 0 {
			rep.Findings = append(rep.Findings, SecurityFinding{
				RuleID:      "GNO-004",
				Severity:    "HIGH",
				Title:       "State mutation after SendCoins (Checks-Effects-Interactions violation)",
				Line:        firstStateWriteAfterSend,
				Func:        fnName,
				Detail:      fmt.Sprintf("`%s` mutates package state at line %d after calling `SendCoins` at line %d.", fnName, firstStateWriteAfterSend, sendCoinsLine),
				Remediation: "Update all balances, flags, and accounting totals strictly BEFORE calling `SendCoins`.",
			})
		}
		_ = hasStateWrite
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
