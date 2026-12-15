import { useCallback, useEffect, useState } from 'react'
import { CommitReportDrawer } from './components/CommitReportDrawer'
import { CreateBountyModal } from './components/CreateBountyModal'
import { Navbar, type NavTab } from './components/Navbar'
import {
  connectAdenaWallet,
  DEFAULT_DEMO_ADDR,
  hasAdenaWallet,
  type WalletState,
} from './lib/adena'
import {
  fetchAionExamples,
  fetchBounties,
  fetchHealth,
  fetchPackages,
  inspectPackage,
} from './lib/api'
import type {
  AionBlueprint,
  BountyReport,
  BountyView,
  HealthResponse,
  PackageDetail,
  PackageSummary,
} from './lib/types'
import { AionLabPage } from './pages/AionLabPage'
import { BountiesPage } from './pages/BountiesPage'
import { DirectoryPage } from './pages/DirectoryPage'
import { PackageInspectPage } from './pages/PackageInspectPage'
import { XRayLabPage } from './pages/XRayLabPage'

function parseInitialRoute(): { tab: NavTab; pkgPath: string | null } {
  const path = window.location.pathname
  const sp = new URLSearchParams(window.location.search)
  if (path === '/pkg' && sp.get('path')) {
    return { tab: 'inspect', pkgPath: sp.get('path') }
  }
  if (path === '/bounties') return { tab: 'bounties', pkgPath: null }
  if (path === '/xray') return { tab: 'xray', pkgPath: null }
  if (path === '/aion-bridge') return { tab: 'aion', pkgPath: null }
  return { tab: 'directory', pkgPath: null }
}

export default function App() {
  const initial = parseInitialRoute()
  const [activeTab, setActiveTab] = useState<NavTab>(initial.tab)
  const [selectedPkg, setSelectedPkg] = useState<string | null>(initial.pkgPath)

  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [packages, setPackages] = useState<PackageSummary[]>([])
  const [bounties, setBounties] = useState<BountyView[]>([])
  const [blueprints, setBlueprints] = useState<AionBlueprint[]>([])
  const [pkgDetail, setPkgDetail] = useState<PackageDetail | null>(null)

  const [loadingList, setLoadingList] = useState(true)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const [detailError, setDetailError] = useState<string | null>(null)
  const [globalError, setGlobalError] = useState<string | null>(null)

  const [wallet, setWallet] = useState<WalletState>({
    mode: 'demo',
    address: DEFAULT_DEMO_ADDR,
    chainId: 'gnoland-1',
    balanceUgnot: 500_000_000,
  })
  const [walletError, setWalletError] = useState<string | null>(null)
  const [connecting, setConnecting] = useState(false)

  const [commitTarget, setCommitTarget] = useState<BountyView | null>(null)
  const [createBountyOpen, setCreateBountyOpen] = useState(false)

  const loadBootstrap = useCallback(async () => {
    setLoadingList(true)
    setGlobalError(null)
    try {
      const [h, pkgs, bnts, aion] = await Promise.all([
        fetchHealth(),
        fetchPackages(),
        fetchBounties(),
        fetchAionExamples(),
      ])
      setHealth(h)
      setPackages(pkgs)
      setBounties(bnts)
      setBlueprints(aion)
    } catch (err) {
      setGlobalError(
        err instanceof Error
          ? err.message
          : 'Failed to reach GnoSight API server',
      )
    } finally {
      setLoadingList(false)
    }
  }, [])

  useEffect(() => {
    loadBootstrap()
  }, [loadBootstrap])

  useEffect(() => {
    if (activeTab !== 'inspect' || !selectedPkg) return
    let alive = true
    setLoadingDetail(true)
    setDetailError(null)
    inspectPackage(selectedPkg)
      .then((d) => {
        if (alive) setPkgDetail(d)
      })
      .catch((err) => {
        if (alive) {
          setPkgDetail(null)
          setDetailError(
            err instanceof Error ? err.message : 'Unable to inspect package',
          )
        }
      })
      .finally(() => {
        if (alive) setLoadingDetail(false)
      })
    return () => {
      alive = false
    }
  }, [activeTab, selectedPkg])

  useEffect(() => {
    const onPop = () => {
      const next = parseInitialRoute()
      setActiveTab(next.tab)
      setSelectedPkg(next.pkgPath)
    }
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])

  const pushUrl = (url: string) => {
    if (window.location.pathname + window.location.search !== url) {
      window.history.pushState({}, '', url)
    }
  }

  const handleNavigate = (tab: NavTab) => {
    setActiveTab(tab)
    if (tab === 'directory') {
      setSelectedPkg(null)
      pushUrl('/')
    } else if (tab === 'bounties') {
      pushUrl('/bounties')
    } else if (tab === 'xray') {
      pushUrl('/xray')
    } else if (tab === 'aion') {
      pushUrl('/aion-bridge')
    }
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  const handleInspectPackage = (pkgPath: string) => {
    setSelectedPkg(pkgPath)
    setActiveTab('inspect')
    pushUrl(`/pkg?path=${encodeURIComponent(pkgPath)}`)
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  const handleConnectAdena = async () => {
    setWalletError(null)
    if (!hasAdenaWallet()) {
      setWalletError('Adena browser extension not found')
      return
    }
    setConnecting(true)
    try {
      const acc = await connectAdenaWallet()
      setWallet(acc)
    } catch (err) {
      setWalletError(
        err instanceof Error ? err.message : 'Adena connection canceled',
      )
    } finally {
      setConnecting(false)
    }
  }

  const handleSwitchDemo = () => {
    setWalletError(null)
    setWallet({
      mode: 'demo',
      address: DEFAULT_DEMO_ADDR,
      chainId: health?.chain_id || 'gnoland-1',
      balanceUgnot: 500_000_000,
    })
  }

  const handleBountyCreated = (bounty: BountyView) => {
    setBounties((prev) => [bounty, ...prev])
    setHealth((prev) =>
      prev
        ? { ...prev, total_bounty_lock: prev.total_bounty_lock + bounty.remaining }
        : prev,
    )
    if (pkgDetail && pkgDetail.summary.pkg_path === bounty.pkg_path) {
      setPkgDetail({
        ...pkgDetail,
        bounties: [bounty, ...pkgDetail.bounties],
      })
    }
  }

  const handleReportCommitted = (bountyId: string, report: BountyReport) => {
    setBounties((prev) =>
      prev.map((b) =>
        b.id === bountyId ? { ...b, reports: [report, ...b.reports] } : b,
      ),
    )
    if (pkgDetail) {
      setPkgDetail({
        ...pkgDetail,
        bounties: pkgDetail.bounties.map((b) =>
          b.id === bountyId ? { ...b, reports: [report, ...b.reports] } : b,
        ),
      })
    }
  }

  return (
    <div className="flex min-h-screen flex-col">
      <Navbar
        activeTab={activeTab}
        onNavigate={handleNavigate}
        health={health}
        wallet={wallet}
        onConnectAdena={handleConnectAdena}
        onSwitchDemo={handleSwitchDemo}
        walletError={walletError}
        connecting={connecting}
      />

      <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 sm:px-6">
        {globalError && (
          <div className="mb-5 rounded-xl border border-rose-500/40 bg-rose-500/15 px-4 py-3 text-xs text-rose-200">
            API Warning: {globalError}. Make sure <code>gnosight-server</code> is running.
          </div>
        )}

        {activeTab === 'directory' && (
          <DirectoryPage
            packages={packages}
            health={health}
            loading={loadingList}
            onInspectPackage={handleInspectPackage}
            onOpenXRayLab={() => handleNavigate('xray')}
            onOpenBounties={() => handleNavigate('bounties')}
          />
        )}

        {activeTab === 'inspect' && (
          <PackageInspectPage
            detail={pkgDetail}
            loading={loadingDetail}
            error={detailError}
            onBack={() => handleNavigate('directory')}
            onCommitBounty={(b) => setCommitTarget(b)}
          />
        )}

        {activeTab === 'bounties' && (
          <BountiesPage
            bounties={bounties}
            loading={loadingList}
            onInspectPackage={handleInspectPackage}
            onCommitBounty={(b) => setCommitTarget(b)}
            onOpenCreateModal={() => setCreateBountyOpen(true)}
          />
        )}

        {activeTab === 'xray' && <XRayLabPage />}

        {activeTab === 'aion' && (
          <AionLabPage blueprints={blueprints} loading={loadingList} />
        )}
      </main>

      <footer className="border-t border-slate-900 bg-[#05070c] py-5 text-center text-[11px] text-slate-500">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-2 px-6">
          <span>
            GnoSight · Native{' '}
            <code className="text-slate-400">gno.land/r/ltzmaxwell/gnosight</code>{' '}
            · Pure Static AST/IR Projection (Zero Hosted Execution)
          </span>
          <span>
            Built for <code className="text-slate-400">gnoland-1</code> · Powered
            by <code className="text-cyan-400/80">gnoprove/cert/v2</code> +{' '}
            <code className="text-violet-400/80">aion emit-gno</code>
          </span>
        </div>
      </footer>

      <CommitReportDrawer
        bounty={commitTarget}
        wallet={wallet}
        onClose={() => setCommitTarget(null)}
        onCommitted={handleReportCommitted}
      />

      <CreateBountyModal
        open={createBountyOpen}
        wallet={wallet}
        defaultPkgPath={
          pkgDetail?.summary.pkg_path || 'gno.land/r/ltzmaxwell/gnocast/markets'
        }
        defaultSrcHash={
          pkgDetail?.summary.src_hash ||
          'sha256:0000000000000000000000000000000000000000000000000000000000000000'
        }
        onClose={() => setCreateBountyOpen(false)}
        onCreated={handleBountyCreated}
      />
    </div>
  )
}
