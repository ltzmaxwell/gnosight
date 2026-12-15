export const REGISTRY_PKG =
  import.meta.env.VITE_REGISTRY_PKG || 'gno.land/r/ltzmaxwell/gnosight/registry'
export const BOUNTIES_PKG =
  import.meta.env.VITE_BOUNTIES_PKG || 'gno.land/r/ltzmaxwell/gnosight/bounties'
export const DEFAULT_DEMO_ADDR = 'g1xnv893735y5ef0we0e8w3empa55lnvkfcmn3qs'

interface AdenaAccount {
  address: string
  coins: string
  chainId: string
  status: string
}

interface AdenaResponse<T = unknown> {
  code: number
  status: string
  type: string
  message: string
  data: T
}

interface AdenaAPI {
  AddEstablish: (siteName: string) => Promise<AdenaResponse>
  GetAccount: () => Promise<AdenaResponse<AdenaAccount>>
  DoContract: (params: {
    messages: Array<{
      type: '/vm.m_call'
      value: {
        caller: string
        send: string
        pkg_path: string
        func: string
        args: string[]
      }
    }>
    gasFee?: number
    gasWanted?: number
    memo?: string
  }) => Promise<AdenaResponse<{ hash?: string }>>
}

declare global {
  interface Window {
    adena?: AdenaAPI
  }
}

export interface WalletState {
  mode: 'adena' | 'demo'
  address: string
  chainId: string
  balanceUgnot: number | null
}

export function hasAdenaWallet(): boolean {
  return typeof window !== 'undefined' && Boolean(window.adena)
}

function parseUgnotCoins(coins: string): number | null {
  const m = coins?.match(/(\d+)ugnot/)
  return m ? Number(m[1]) : null
}

export async function connectAdenaWallet(): Promise<WalletState> {
  if (!window.adena) {
    throw new Error('Adena browser extension not detected')
  }
  await window.adena.AddEstablish('GnoSight')
  const acc = await window.adena.GetAccount()
  if (!acc?.data?.address) {
    throw new Error(acc?.message || 'Unable to read Adena account')
  }
  return {
    mode: 'adena',
    address: acc.data.address,
    chainId: acc.data.chainId || 'gnoland-1',
    balanceUgnot: parseUgnotCoins(acc.data.coins),
  }
}

async function execMsgCall(params: {
  caller: string
  pkgPath: string
  func: string
  args: string[]
  sendUgnot?: number
  memo?: string
}): Promise<string> {
  if (!window.adena) {
    throw new Error('Adena wallet is not connected')
  }
  const send = params.sendUgnot && params.sendUgnot > 0 ? `${params.sendUgnot}ugnot` : ''
  const res = await window.adena.DoContract({
    messages: [
      {
        type: '/vm.m_call',
        value: {
          caller: params.caller,
          send,
          pkg_path: params.pkgPath,
          func: params.func,
          args: params.args,
        },
      },
    ],
    gasFee: 1_000_000,
    gasWanted: 5_000_000,
    memo: params.memo || 'GnoSight',
  })
  if (res.status !== 'success' && res.code !== 0) {
    throw new Error(res.message || 'Transaction rejected by Adena')
  }
  return res.data?.hash || 'submitted'
}

export function txCreateBounty(input: {
  caller: string
  pkgPath: string
  srcHash: string
  title: string
  targetInvariants: string
  expiresAt: number
  criticalMax: number
  highMax: number
  mediumMax: number
  depositUgnot: number
}): Promise<string> {
  return execMsgCall({
    caller: input.caller,
    pkgPath: BOUNTIES_PKG,
    func: 'CreateBounty',
    args: [
      input.pkgPath,
      input.srcHash,
      input.title,
      input.targetInvariants,
      String(input.expiresAt),
      String(input.criticalMax),
      String(input.highMax),
      String(input.mediumMax),
    ],
    sendUgnot: input.depositUgnot,
    memo: `GnoSight CreateBounty ${input.pkgPath}`,
  })
}

export function txCommitReport(input: {
  caller: string
  bountyId: string
  severity: string
  commitHash: string
}): Promise<string> {
  return execMsgCall({
    caller: input.caller,
    pkgPath: BOUNTIES_PKG,
    func: 'CommitReport',
    args: [input.bountyId, input.severity, input.commitHash],
    memo: `GnoSight CommitReport ${input.bountyId}`,
  })
}

export function txRevealReport(input: {
  caller: string
  bountyId: string
  reportId: string
  payload: string
  salt: string
}): Promise<string> {
  return execMsgCall({
    caller: input.caller,
    pkgPath: BOUNTIES_PKG,
    func: 'RevealReport',
    args: [input.bountyId, input.reportId, input.payload, input.salt],
    memo: `GnoSight RevealReport ${input.bountyId}/${input.reportId}`,
  })
}

export function txRevokeCertificate(input: {
  caller: string
  certId: string
  reason: string
}): Promise<string> {
  return execMsgCall({
    caller: input.caller,
    pkgPath: REGISTRY_PKG,
    func: 'RevokeCertificate',
    args: [input.certId, input.reason],
    memo: `GnoSight RevokeCertificate ${input.certId}`,
  })
}
