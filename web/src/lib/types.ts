export type LayerKey = 'persisted' | 'capture' | 'crossing' | 'spec' | 'finding'

export interface PersistedVar {
  name: string
  type: string
  line: number
  kind: 'tree' | 'pointer' | 'slice' | 'map' | 'banker' | 'value' | string
  mutable: boolean
}

export interface ClosureCapture {
  var_name: string
  line: number
  func: string
}

export interface CrossingSite {
  kind: 'entrypoint' | 'cross_call' | 'banker_mint' | 'origin_send' | string
  name: string
  line: number
  note: string
}

export interface SpecClause {
  func: string
  kind: 'requires' | 'ensures' | 'nopanic' | 'decreases' | 'invariant' | 'preserves' | string
  clause: string
  line: number
}

export interface SecurityFinding {
  rule_id: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'INFO' | string
  title: string
  line: number
  func?: string
  detail: string
  remediation: string
}

export interface LineTag {
  line: number
  layer: LayerKey
  badge: string
  tone: 'amber' | 'violet' | 'cyan' | 'emerald' | 'rose' | string
  tip: string
}

export interface ExportedFunc {
  name: string
  line: number
  is_crossing: boolean
  has_spec: boolean
  spec_count: number
}

export interface XRayReport {
  file_name: string
  package_name: string
  src_hash: string
  line_count: number
  imports: string[]
  persisted_vars: PersistedVar[]
  closure_captures: ClosureCapture[]
  crossing_sites: CrossingSite[]
  specs: SpecClause[]
  exported_funcs: ExportedFunc[]
  findings: SecurityFinding[]
  line_tags: LineTag[]
  parse_error?: string
}

export interface CertFile {
  name: string
  hash: string
  lines: number
}

export interface CertPackage {
  path: string
  source?: string[]
  scope: 'package' | 'excerpt' | string
  srcHash: string
  files?: CertFile[]
  coverage?: string
}

export interface CertProver {
  name: string
  version: string
  commit: string
  args?: string[]
}

export interface CertBackend {
  image: string
  z3: string
  timeout: string
}

export interface CertRequire {
  func: string
  clause: string
}

export interface CertVacuity {
  contracts: string
  bodies: string
  vacuous?: string[]
  unread?: string[]
}

export interface CertResult {
  verdict: 'PROVED' | 'PARTIAL' | 'REFUSED' | 'REVOKED' | string
  summary: string
  proved: string[]
  assumed: string[]
  notCovered: string[]
  premises: string[]
  premisesTested: string[]
  reads: string[]
  reentrancy: string[]
  measures: string[]
  invariants: string[]
  requires: CertRequire[]
  nopanic: string[]
  callbacks: string[]
  refused: string[]
  vacuity: CertVacuity
}

export interface CertRevocation {
  revoked_at: number
  revoked_by: string
  reason: string
}

export interface CertAttestation {
  cert_hash: string
  signer_pubkey?: string
  signature?: string
  signed_payload?: string
  verified: boolean
}

export interface GnoproveCert {
  schema: string
  package: CertPackage
  prover: CertProver
  backend: CertBackend
  backends?: Record<string, CertBackend>
  result: CertResult
  revoked?: CertRevocation
  attestation?: CertAttestation
}

export interface BountyReport {
  id: string
  bounty_id: string
  reporter: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | string
  commit_hash: string
  payload?: string
  status: 'COMMITTED' | 'REVEALED' | 'PAID' | 'REJECTED' | 'DISPUTED' | string
  committed_at: number
  payout?: number
  note?: string
}

export interface BountyView {
  id: string
  pkg_path: string
  src_hash: string
  title: string
  target_invariants: string
  sponsor: string
  total_funded: number
  remaining: number
  paid_out: number
  critical_max: number
  high_max: number
  medium_max: number
  created_at: number
  expires_at: number
  active: boolean
  reports: BountyReport[]
}

export interface PackageSummary {
  pkg_path: string
  category: string
  description: string
  src_hash: string
  gnovm_commit: string
  chain_version_match: boolean
  scope: 'package' | 'excerpt' | string
  verdict: 'PROVED' | 'PARTIAL' | 'REFUSED' | 'REVOKED' | string
  prover: string
  backends: string[]
  proved_count: number
  premises_count: number
  premises_tested_count: number
  refused_count: number
  finding_count: number
  critical_findings: number
  bounty_remaining: number
  attested_on_chain: boolean
  attestation_verified?: boolean
  cert_schema?: string
  cert_id?: string
}

export interface PackageDetail {
  summary: PackageSummary
  source_file: string
  source_code: string
  xray: XRayReport
  cert?: GnoproveCert
  bounties: BountyView[]
  recheck_cmd: string
}

export interface AionBlueprint {
  id: string
  title: string
  description: string
  pkg_path: string
  aion_source: string
  emitted_gno: string
  emit_cmd: string
  verify_cmd: string
  xray: XRayReport
  guarantees: string[]
}

export interface HealthResponse {
  ok: boolean
  chain_id: string
  gnovm_commit: string
  registry_pkg: string
  bounties_pkg: string
  package_count: number
  active_certs: number
  revoked_certs: number
  total_bounty_lock: number
  total_findings: number
}
