import type {
  AionBlueprint,
  BountyReport,
  BountyView,
  HealthResponse,
  PackageDetail,
  PackageSummary,
  XRayReport,
} from './types'

const API_BASE = import.meta.env.VITE_API_BASE || ''

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  })
  const text = await res.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      throw new Error(`Invalid JSON from ${path}: ${text.slice(0, 120)}`)
    }
  }
  if (!res.ok) {
    const errMsg =
      data && typeof data === 'object' && 'error' in data
        ? String((data as { error: unknown }).error)
        : `HTTP ${res.status}`
    throw new Error(errMsg)
  }
  return data as T
}

export function fetchHealth(): Promise<HealthResponse> {
  return request<HealthResponse>('/api/health')
}

export async function fetchPackages(filters?: {
  q?: string
  verdict?: string
  scope?: string
}): Promise<PackageSummary[]> {
  const sp = new URLSearchParams()
  if (filters?.q) sp.set('q', filters.q)
  if (filters?.verdict && filters.verdict !== 'ALL') sp.set('verdict', filters.verdict)
  if (filters?.scope && filters.scope !== 'all') sp.set('scope', filters.scope)
  const qs = sp.toString()
  const res = await request<{ packages: PackageSummary[]; count: number }>(
    `/api/packages${qs ? `?${qs}` : ''}`,
  )
  return res.packages ?? []
}

export function inspectPackage(pkgPath: string): Promise<PackageDetail> {
  return request<PackageDetail>(
    `/api/packages/inspect?path=${encodeURIComponent(pkgPath)}`,
  )
}

export function analyzeSource(fileName: string, source: string): Promise<XRayReport> {
  return request<XRayReport>('/api/analyze', {
    method: 'POST',
    body: JSON.stringify({ file_name: fileName, source }),
  })
}

export async function fetchBounties(): Promise<BountyView[]> {
  const res = await request<{ bounties: BountyView[]; count: number }>('/api/bounties')
  return res.bounties ?? []
}

export async function createDemoBounty(input: {
  pkg_path: string
  title: string
  target_invariants: string
  sponsor: string
  amount: number
  days: number
}): Promise<BountyView> {
  const res = await request<{ bounty: BountyView }>('/api/demo/bounties', {
    method: 'POST',
    body: JSON.stringify(input),
  })
  return res.bounty
}

export async function commitDemoReport(
  bountyId: string,
  input: {
    reporter: string
    severity: string
    commit_hash: string
  },
): Promise<BountyReport> {
  const res = await request<{ report: BountyReport }>(
    `/api/demo/bounties/${encodeURIComponent(bountyId)}/commit`,
    {
      method: 'POST',
      body: JSON.stringify(input),
    },
  )
  return res.report
}

export async function fetchAionExamples(): Promise<AionBlueprint[]> {
  const res = await request<{ blueprints: AionBlueprint[] }>('/api/aion-examples')
  return res.blueprints ?? []
}
