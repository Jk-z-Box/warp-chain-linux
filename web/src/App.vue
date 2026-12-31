<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { api, getToken, setToken, formatBytes, formatTime } from './api'
import QRCode from 'qrcode'

const token = ref(getToken())
const pageOrigin = window.location.origin
const loginUser = ref('admin')
const loginPass = ref('')
const loginErr = ref('')

const tab = ref<'dashboard' | 'pool' | 'outbounds' | 'inbounds' | 'settings'>('dashboard')
const poolSubTab = ref<'in_pool' | 'verified' | 'cooldown' | 'raw' | 'strategy'>('in_pool')
const toastMsg = ref('')
let toastTimer: any = null
function notify(msg: string) {
  toastMsg.value = msg
  clearTimeout(toastTimer)
  toastTimer = setTimeout(() => { toastMsg.value = '' }, 3200)
}

// Live state
const wsConnected = ref(false)
const status = ref<any>(null)
const connections = ref<any>({ connections: [], downloadTotal: 0, uploadTotal: 0 })
const traffic = ref<any>({ up_bps: 0, down_bps: 0, upload_total: 0, download_total: 0, active_count: 0 })
const rttHistory = ref<number[]>([])
const speedHistory = ref<number[]>([])
const logs = ref<any[]>([])
const endpoints = ref<any[]>([])
const sources = ref<any[]>([])
const switchEvents = ref<any[]>([])
const outbounds = ref<any[]>([])
const groups = ref<any[]>([])
const inbounds = ref<any[]>([])
const sysConfig = ref<any>(null)

// Filters & modals
const epTransFilter = ref('all')
const epImportModal = ref(false)
const epImportPayload = ref('')
const srcModal = ref(false)
const newSource = ref({ name: '', type: 'github_url', url_or_content: '' })
const histModal = ref(false)
const histItems = ref<any[]>([])
const histTitle = ref('')

// Outbound modal
const obModal = ref(false)
const obImportModal = ref(false)
const obImportText = ref('')
const obImportSubURL = ref('')
const obImportDetour = ref(true)
const obForm = ref<any>({
  id: 0, name: '', tag: '', protocol: 'vmess', enabled: true, detour_warp: true,
  server: '', server_port: 443, uuid: '', password: '', method: 'aes-128-gcm',
  username: '', sni: '', tls_enabled: true, insecure: false, transport_type: 'tcp', ws_path: '/ws',
  wg_address: '10.0.0.2/32', wg_priv: '', wg_pub: '',
})

// Outbound group modal
const grpModal = ref(false)
const grpForm = ref<any>({ id: 0, name: '', tag: '', type: 'urltest', member_tags: [] as string[], default_tag: '' })

// Inbound modal & share
const inModal = ref(false)
const inForm = ref<any>({
  id: 0, name: '', tag: '', protocol: 'vmess', listen: '0.0.0.0', port: 20443,
  external_host: '', external_port: 0, enabled: true, target_outbound_tag: 'warp-transport',
  uuid: '', password: '', method: 'aes-128-gcm', tls_enabled: false, sni: '',
  transport_type: 'tcp', ws_path: '/ws', reality_enabled: false, reality_priv: '', reality_pub: '', reality_sid: '',
})
const shareModal = ref(false)
const shareURI = ref('')
const shareQR = ref('')
const shareTitle = ref('')

// WARP register & password
const warpTeamJWT = ref('')
const warpLicense = ref('')
const passForm = ref({ old_password: '', new_password: '', cli_password: '' })
const updateInfo = ref<any>(null)

// Strategy & 3-list text bindings
const colosText = ref('')
const excludeColosText = ref('')
const preferredColosText = ref('')
const blacklistText = ref('')
const forceTestText = ref('')
const exemptText = ref('')
const wgReservedText = ref('')

function splitListText(txt: string): string[] {
  return txt.split(/[\n,\s]+/).map(s => s.trim()).filter(Boolean)
}

function parseWGReservedText(txt: string): number[] {
  const nums = txt.split(/[\n,\s]+/).map(s => Number(s.trim())).filter(n => Number.isInteger(n) && n >= 0 && n <= 255)
  return nums.length === 3 ? nums : []
}

function syncStrategyTexts(cfg: any) {
  const sc = cfg?.scanner || {}
  colosText.value = (sc.colos || []).join(', ')
  excludeColosText.value = (sc.exclude_colos || []).join(', ')
  preferredColosText.value = (sc.preferred_colos || []).join(', ')
  blacklistText.value = (sc.ip_blacklist || []).join('\n')
  forceTestText.value = (sc.post_pool_speed_test?.force_test_list || []).join('\n')
  exemptText.value = (sc.post_pool_speed_test?.exempt_list || []).join('\n')
  wgReservedText.value = (cfg?.warp?.wg_reserved || []).join(', ')
}

const currentEpStatusFilter = () => {
  if (poolSubTab.value === 'strategy') return 'in_pool'
  return poolSubTab.value
}

const sortedLiveSlots = computed(() => {
  const slots = [...(status.value?.runtime?.slots || [])]
  const mode = sysConfig.value?.scanner?.selection_mode || 'latency'
  return slots.sort((a: any, b: any) => {
    const aHas = a.state === 'ready' && a.endpoint
    const bHas = b.state === 'ready' && b.endpoint
    if (aHas !== bHas) return aHas ? -1 : 1
    if (!aHas && !bHas) return a.index - b.index
    if (mode === 'score') {
      const sd = (b.endpoint?.score || 0) - (a.endpoint?.score || 0)
      if (Math.abs(sd) > 0.01) return sd
    }
    const ar = a.endpoint?.tun_rtt_ms > 0 ? a.endpoint.tun_rtt_ms : 99999
    const br = b.endpoint?.tun_rtt_ms > 0 ? b.endpoint.tun_rtt_ms : 99999
    if (Math.abs(ar - br) > 0.2) return ar - br
    return (b.endpoint?.score || 0) - (a.endpoint?.score || 0)
  })
})

const readySlotsCount = computed(() => (status.value?.runtime?.slots || []).filter((s: any) => s.state === 'ready').length)

const pipelineStage = computed(() => {
  const ph = status.value?.runtime?.scan?.phase || ''
  if (!status.value?.runtime?.scan?.running) {
    if (status.value?.runtime?.active_endpoint) return 4
    if (readySlotsCount.value > 0) return 3
    return 0
  }
  if (ph.startsWith('l5_')) return 4
  if (ph.startsWith('l4_') || ph.includes('pool')) return 3
  if (ph.startsWith('l3_')) return 2
  return 1
})

let ws: WebSocket | null = null

async function doLogin() {
  loginErr.value = ''
  try {
    const res = await api<{ token: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username: loginUser.value, password: loginPass.value }),
    })
    setToken(res.token)
    token.value = res.token
    await loadAll()
    connectWS()
  } catch (e: any) {
    loginErr.value = e.message
  }
}

function logout() {
  setToken('')
  token.value = ''
  ws?.close()
}

async function loadAll() {
  if (!token.value) return
  try {
    const [st, eps, srcs, evs, obs, grps, ins, cfg] = await Promise.all([
      api('/api/status'),
      api(`/api/endpoints?status=${currentEpStatusFilter()}&transport=${epTransFilter.value}`),
      api('/api/sources'),
      api('/api/switch-events'),
      api('/api/outbounds'),
      api('/api/outbound-groups'),
      api('/api/inbounds'),
      api('/api/config'),
    ])
    status.value = st
    endpoints.value = eps
    sources.value = srcs
    switchEvents.value = evs
    outbounds.value = obs
    groups.value = grps
    inbounds.value = ins
    sysConfig.value = cfg
    syncStrategyTexts(cfg)
  } catch (e: any) {
    notify(e.message)
  }
}

async function reloadEndpoints() {
  endpoints.value = await api(`/api/endpoints?status=${currentEpStatusFilter()}&transport=${epTransFilter.value}`)
}

function switchPoolSubTab(next: 'in_pool' | 'verified' | 'cooldown' | 'raw' | 'strategy') {
  poolSubTab.value = next
  if (next !== 'strategy') {
    reloadEndpoints()
  }
}

function formatRate(bps: number): string {
  if (!bps || bps <= 0) return '0 B/s'
  return `${formatBytes(bps)}/s`
}

function sparklinePoints(arr: number[], w = 220, h = 44): string {
  if (!arr.length) return ''
  const max = Math.max(...arr, 1)
  const min = Math.min(...arr, 0)
  const span = Math.max(max - min, 1)
  return arr.map((v, i) => {
    const x = arr.length === 1 ? w : (i / (arr.length - 1)) * w
    const y = h - ((v - min) / span) * (h - 6) - 3
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }).join(' ')
}

function upsertLiveEndpoint(ep: any) {
  if (!ep || !ep.ip) return
  const sf = currentEpStatusFilter()
  if (sf === 'in_pool' && (!ep.in_pool || ep.status === 'banned' || ep.status === 'cooldown')) return
  if (sf === 'verified' && (!(ep.tun_rtt_ms > 0) || ep.status === 'banned' || ep.status === 'cooldown')) return
  if (sf === 'cooldown' && ep.status !== 'cooldown') return
  if (sf === 'raw' && (ep.tun_rtt_ms > 0 || ep.in_pool || ep.status !== 'candidate')) return
  if (epTransFilter.value !== 'all' && ep.transport !== epTransFilter.value) return

  const idx = endpoints.value.findIndex((x: any) => x.id === ep.id || (x.ip === ep.ip && x.port === ep.port && x.transport === ep.transport))
  if (idx >= 0) {
    endpoints.value[idx] = ep
  } else {
    endpoints.value.unshift(ep)
  }
  const mode = sysConfig.value?.scanner?.selection_mode || 'latency'
  endpoints.value.sort((a: any, b: any) => {
    if ((b.pinned ? 1 : 0) !== (a.pinned ? 1 : 0)) return (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0)
    if (mode === 'score') {
      const sd = (b.score || 0) - (a.score || 0)
      if (Math.abs(sd) > 0.01) return sd
    }
    const ar = a.tun_rtt_ms > 0 ? a.tun_rtt_ms : 99999
    const br = b.tun_rtt_ms > 0 ? b.tun_rtt_ms : 99999
    if (Math.abs(ar - br) > 0.2) return ar - br
    return (b.score || 0) - (a.score || 0)
  })
}

function connectWS() {
  if (!token.value) return
  ws?.close()
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:'
  ws = new WebSocket(`${proto}//${location.host}/api/ws/live?token=${encodeURIComponent(token.value)}`)
  ws.onopen = () => { wsConnected.value = true }
  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data)
      if (msg.type === 'init') {
        logs.value = msg.logs || []
        if (status.value) status.value.runtime = msg.runtime
        if (msg.connections) connections.value = msg.connections
      } else if (msg.type === 'log') {
        logs.value.push(msg.entry)
        if (logs.value.length > 300) logs.value.shift()
      } else if (msg.type === 'scan_progress') {
        if (status.value?.runtime) status.value.runtime.scan = msg.scan
      } else if (msg.type === 'post_speedtest') {
        if (status.value?.runtime?.pool) {
          status.value.runtime.pool.post_speed_running = true
          status.value.runtime.pool.post_speed_done = msg.done
          status.value.runtime.pool.post_speed_total = msg.total
          status.value.runtime.pool.post_speed_target = msg.target
        }
      } else if (msg.type === 'endpoint_update') {
        upsertLiveEndpoint(msg.endpoint)
        if (status.value?.runtime?.active_endpoint && msg.endpoint?.id === status.value.runtime.active_endpoint.id) {
          status.value.runtime.active_endpoint = msg.endpoint
        }
      } else if (msg.type === 'switch_event') {
        switchEvents.value.unshift({
          id: Date.now(), from_endpoint: msg.from, to_endpoint: msg.to, reason: msg.reason, created_at: Math.floor(Date.now() / 1000),
        })
      } else if (msg.type === 'unlock_update') {
        if (status.value?.runtime) status.value.runtime.unlock = msg.unlock
      } else if (msg.type === 'tick') {
        if (status.value) status.value.runtime = msg.runtime
        if (msg.connections) connections.value = msg.connections
        if (msg.traffic) traffic.value = msg.traffic
        const rtt = msg.runtime?.active_endpoint?.tun_rtt_ms || msg.runtime?.active_endpoint?.rtt_ms || 0
        if (rtt > 0) {
          rttHistory.value.push(rtt)
          if (rttHistory.value.length > 60) rttHistory.value.shift()
        }
        const dlKB = (msg.traffic?.down_bps || 0) / 1024
        speedHistory.value.push(dlKB)
        if (speedHistory.value.length > 60) speedHistory.value.shift()
      }
    } catch {}
  }
  ws.onclose = () => {
    wsConnected.value = false
    if (token.value) setTimeout(connectWS, 2500)
  }
}

async function measureActiveSpeed() {
  try {
    notify('正在通过当前主用 WARP 隧道实测下载带宽...')
    const res = await api<{ speed_mbps: number }>('/api/warp/speedtest', { method: 'POST' })
    notify(`实测带宽: ${res.speed_mbps.toFixed(2)} Mbps`)
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

onMounted(() => {
  window.addEventListener('auth-expired', () => { token.value = '' })
  if (token.value) {
    loadAll()
    connectWS()
  }
})
onUnmounted(() => { ws?.close() })

// Actions
async function registerWARP() {
  try {
    notify('正在注册 WARP MASQUE 设备...')
    await api('/api/warp/register', {
      method: 'POST',
      body: JSON.stringify({ team_jwt: warpTeamJWT.value, license_key: warpLicense.value }),
    })
    notify('WARP 注册成功，正在启动多槽位隧道')
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function registerWG() {
  try {
    notify('正在生成 / 同步 WireGuard UDP 凭据...')
    const res = await api<any>('/api/warp/wg-register', { method: 'POST' })
    notify(`WARP WireGuard 凭据已就绪 (${res.ipv4 || 'wg'})`)
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function startScan(withSpeed: boolean) {
  try {
    await api('/api/scanner/start', { method: 'POST', body: JSON.stringify({ with_speed: withSpeed }) })
    notify(withSpeed ? '已启动含带宽筛选的深度优选' : '已启动延迟优先优选扫描')
  } catch (e: any) { notify(e.message) }
}

async function stopScan() {
  await api('/api/scanner/stop', { method: 'POST' })
  notify('已停止扫描')
}

async function reconcileSlots() {
  try {
    await api('/api/slots/reconcile', { method: 'POST' })
    notify('已触发多槽位实时隧道重整（按当前策略补齐并发热切换最优节点）')
  } catch (e: any) { notify(e.message) }
}

const unlockRefreshAllowReg = ref(false)
const hostEgressBusy = ref(false)
const kernelRepairBusy = ref(false)
const unlockServiceList = [
  { id: 'chatgpt', name: 'ChatGPT / OpenAI', cat: 'AI' },
  { id: 'claude', name: 'Claude', cat: 'AI' },
  { id: 'gemini', name: 'Google Gemini', cat: 'AI' },
  { id: 'netflix', name: 'Netflix', cat: '流媒体' },
  { id: 'youtube', name: 'YouTube Premium', cat: '流媒体' },
  { id: 'disney', name: 'Disney+', cat: '流媒体' },
  { id: 'tiktok', name: 'TikTok', cat: '流媒体' },
]

function isUnlockRequired(id: string): boolean {
  const arr = sysConfig.value?.scanner?.unlock_monitor?.required_services || []
  return arr.includes(id)
}

async function persistUnlockConfig(msg: string) {
  if (!sysConfig.value) return
  try {
    await api('/api/config', { method: 'PUT', body: JSON.stringify(sysConfig.value) })
    notify(msg)
  } catch (e: any) { notify(e.message) }
}

async function toggleUnlockEnabled() {
  if (!sysConfig.value?.scanner?.unlock_monitor) return
  await persistUnlockConfig(sysConfig.value.scanner.unlock_monitor.enabled ? '已开启流媒体/AI解锁定时监控' : '已关闭流媒体/AI解锁定时监控')
}

async function changeStackPolicy() {
  if (!sysConfig.value?.scanner?.unlock_monitor) return
  const labels: Record<string, string> = {
    either: 'IPv4 / IPv6 任一达标即可',
    both: 'IPv4 + IPv6 双栈同时达标',
    ipv4: '仅要求 IPv4 达标',
    ipv6: '仅要求 IPv6 达标',
  }
  const p = sysConfig.value.scanner.unlock_monitor.stack_policy || 'either'
  await persistUnlockConfig(`已切换双栈解锁判定策略：${labels[p] || p}`)
}

async function toggleHostEgress() {
  if (hostEgressBusy.value) return
  const next = !status.value?.runtime?.host_egress_enabled
  hostEgressBusy.value = true
  try {
    notify(next ? '正在开启 VPS 宿主机默认双栈 WARP 出口 (自动绕过 Tailscale/局域网)...' : '正在关闭宿主机默认 WARP 出口并清理策略路由...')
    const res = await api<any>('/api/warp/host-egress', {
      method: 'POST',
      body: JSON.stringify({ enabled: next }),
    })
    if (status.value?.runtime) {
      status.value.runtime.host_egress_enabled = !!res.host_egress_enabled
      status.value.runtime.host_egress_active = !!res.host_egress_active
      if (res.host_egress_engine) status.value.runtime.host_egress_engine = res.host_egress_engine
      if (res.kernel_wg) status.value.runtime.kernel_wg = res.kernel_wg
    }
    if (sysConfig.value?.warp) {
      sysConfig.value.warp.host_egress_enabled = !!res.host_egress_enabled
    }
    const engName = res.host_egress_engine === 'kernel_wg' ? '内核 WireGuard 极速引擎' : '混合用户态 TUN'
    notify(res.host_egress_enabled
      ? (res.host_egress_active ? `已开启 VPS 宿主机默认双栈出口 (${engName})` : '已启用宿主机默认出口，等待 WARP 节点就绪后自动激活')
      : '已关闭宿主机默认 WARP 出口，宿主机已恢复原默认路由')
    await loadAll()
  } catch (e: any) {
    notify(`切换宿主机默认出口失败: ${e.message}`)
  } finally {
    hostEgressBusy.value = false
  }
}

async function repairKernelWG() {
  if (kernelRepairBusy.value) return
  kernelRepairBusy.value = true
  try {
    notify('正在自动诊断并修复系统内核 WireGuard 支持 (安装 wireguard-tools / DKMS)...')
    const res = await api<any>('/api/system/repair-kernel-wg', { method: 'POST' })
    if (status.value?.runtime && res.kernel_wg) {
      status.value.runtime.kernel_wg = res.kernel_wg
    }
    notify(res.kernel_wg?.last_repair_detail || '内核 WireGuard 修复完成')
    await loadAll()
  } catch (e: any) {
    notify(`内核修复提示: ${e.message}`)
    await loadAll()
  } finally {
    kernelRepairBusy.value = false
  }
}

function hostEgressEngineText(rt: any): string {
  if (!rt?.host_egress_active) {
    return rt?.host_egress_enabled ? '宿主机出口: 待激活' : '宿主机出口: 关闭'
  }
  return rt?.host_egress_engine === 'kernel_wg' ? '内核 WireGuard 极速 (warp0)' : '用户态混合栈 (warp0)'
}

function isKernelWGHostEgress(rt: any): boolean {
  return !!(rt?.host_egress_active && rt?.host_egress_engine === 'kernel_wg')
}

function endpointMatchesHostEgress(ep: any, hostLabel?: string): boolean {
  if (!ep || !hostLabel) return false
  const exact = `${ep.ip}:${ep.port} (${ep.transport})`
  return hostLabel === exact || hostLabel.startsWith(`${ep.ip}:${ep.port} `)
}

function isSlotHostEgress(sl: any): boolean {
  return isKernelWGHostEgress(status.value?.runtime) && endpointMatchesHostEgress(sl?.endpoint, status.value?.runtime?.host_egress_endpoint)
}

const isHostEgressSameAsPrimary = computed(() =>
  isKernelWGHostEgress(status.value?.runtime) &&
  endpointMatchesHostEgress(status.value?.runtime?.active_endpoint, status.value?.runtime?.host_egress_endpoint),
)

async function toggleUnlockRequired(id: string) {
  if (!sysConfig.value?.scanner?.unlock_monitor) return
  const cur: string[] = [...(sysConfig.value.scanner.unlock_monitor.required_services || [])]
  const idx = cur.indexOf(id)
  if (idx >= 0) cur.splice(idx, 1)
  else cur.push(id)
  sysConfig.value.scanner.unlock_monitor.required_services = cur
  await persistUnlockConfig(`已更新需解锁监测服务 (${cur.length} 项)`)
}

async function runUnlockCheck(checkAll = true) {
  try {
    notify('正在通过当前 WARP 出口检测流媒体与 AI 解锁状态...')
    const rep = await api<any>('/api/unlock/check', {
      method: 'POST',
      body: JSON.stringify({ check_all: checkAll, auto_refresh: false }),
    })
    if (status.value?.runtime) status.value.runtime.unlock = rep
    notify(rep.required_passed ? '解锁检测完成：已满足全部必选服务' : '解锁检测完成：存在未解锁服务，可点击「重新获取 WARP 出口」')
  } catch (e: any) { notify(e.message) }
}

async function refreshUnlockExit() {
  try {
    notify('正在轮换槽位/节点以重新获取可用 WARP 解锁出口...')
    const res = await api<any>('/api/unlock/refresh', {
      method: 'POST',
      body: JSON.stringify({ reregister: unlockRefreshAllowReg.value }),
    })
    if (status.value?.runtime && res.unlock) status.value.runtime.unlock = res.unlock
    notify(res.message || '已完成 WARP 出口重获取')
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

function unlockBadge(st: string) {
  if (st === 'unlocked') return 'badge-green'
  if (st === 'originals_only' || st === 'partial') return 'badge-amber'
  if (st === 'blocked' || st === 'error') return 'badge-red'
  return 'badge-muted'
}

function unlockStatusLabel(s: any) {
  const reg = s.region ? ` (${s.region})` : ''
  if (s.status === 'unlocked') {
    const v4 = s.ipv4?.status
    const v6 = s.ipv6?.status
    const otherBlocked = (st?: string) => st === 'blocked' || st === 'originals_only'
    if (v4 === 'unlocked' && otherBlocked(v6)) {
      return `已解锁 (仅v4${s.region ? '·' + s.region : ''})`
    }
    if (v6 === 'unlocked' && otherBlocked(v4)) {
      return `已解锁 (仅v6${s.region ? '·' + s.region : ''})`
    }
    return `已解锁${reg}`
  }
  if (s.status === 'partial') return `仅单栈解锁${reg}`
  if (s.status === 'originals_only') return `仅自制剧${reg}`
  if (s.status === 'blocked') return `受限${reg}`
  if (s.status === 'unsupported') return '无记录'
  if (s.status === 'error') return '超时/错误'
  return '未检测'
}

function stackPillText(prefix: string, st: any) {
  if (!st || !st.status || st.status === 'untested') return `${prefix}:未测`
  const reg = st.region ? ` ${st.region}` : ''
  if (st.status === 'unlocked') return `${prefix}:解锁${reg}`
  if (st.status === 'originals_only') return `${prefix}:自制${reg}`
  if (st.status === 'blocked') return `${prefix}:受限${reg}`
  if (st.status === 'unsupported') return `${prefix}:无记录`
  if (st.status === 'error') return `${prefix}:超时`
  return `${prefix}:未测`
}

async function pruneEndpoints() {
  try {
    const res = await api<{ pruned: number }>('/api/endpoints/prune', { method: 'POST' })
    notify(`已清理 ${res.pruned} 条冗余未验证候选节点`)
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function findSNI() {
  try {
    notify('正在探测可用 MASQUE SNI，请稍候...')
    const res = await api<{ sni: string }>('/api/scanner/find-sni', { method: 'POST', body: JSON.stringify({ proto: 'masque-h2' }) })
    notify(`发现可用 SNI: ${res.sni}`)
    if (sysConfig.value) sysConfig.value.warp.default_sni = res.sni
  } catch (e: any) { notify(e.message) }
}

async function syncSources() {
  try {
    const res = await api<{ synced: number }>('/api/sources/sync', { method: 'POST' })
    notify(`已同步 ${res.synced} 条候选记录`)
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function epAction(id: number, action: string) {
  try {
    await api(`/api/endpoints/${id}/action`, { method: 'POST', body: JSON.stringify({ action }) })
    notify(`操作完成: ${action}`)
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function viewEpHistory(ep: any) {
  histTitle.value = `${ep.ip}:${ep.port} (${ep.transport.toUpperCase()})`
  histItems.value = await api(`/api/endpoints/${ep.id}/history`)
  histModal.value = true
}

async function submitEpImport() {
  const res = await api<{ added: number }>('/api/endpoints', {
    method: 'POST', body: JSON.stringify({ payload: epImportPayload.value }),
  })
  notify(`已导入 ${res.added} 个候选节点`)
  epImportModal.value = false
  epImportPayload.value = ''
  await reloadEndpoints()
}

async function createSource() {
  await api('/api/sources', { method: 'POST', body: JSON.stringify(newSource.value) })
  srcModal.value = false
  newSource.value = { name: '', type: 'github_url', url_or_content: '' }
  await loadAll()
}

async function deleteSource(id: number) {
  await api(`/api/sources/${id}`, { method: 'DELETE' })
  await loadAll()
}

// Outbounds
function openNewOutbound() {
  obForm.value = {
    id: 0, name: '', tag: '', protocol: 'vmess', enabled: true, detour_warp: true,
    server: '', server_port: 443, uuid: '', password: '', method: 'aes-128-gcm',
    username: '', sni: '', tls_enabled: true, insecure: false, transport_type: 'tcp', ws_path: '/ws',
    wg_address: '10.0.0.2/32', wg_priv: '', wg_pub: '',
  }
  obModal.value = true
}

function editOutbound(ob: any) {
  const cfg = JSON.parse(ob.config_json || '{}')
  obForm.value = {
    id: ob.id, name: ob.name, tag: ob.tag, protocol: ob.protocol, enabled: ob.enabled, detour_warp: ob.detour_warp,
    server: cfg.server || cfg.peers?.[0]?.address || '',
    server_port: cfg.server_port || cfg.peers?.[0]?.port || 443,
    uuid: cfg.uuid || '', password: cfg.password || '', method: cfg.method || 'aes-128-gcm',
    username: cfg.username || '',
    sni: cfg.tls?.server_name || '',
    tls_enabled: !!cfg.tls?.enabled,
    insecure: !!cfg.tls?.insecure,
    transport_type: cfg.transport?.type || 'tcp',
    ws_path: cfg.transport?.path || '/ws',
    wg_address: (cfg.address && cfg.address[0]) || '10.0.0.2/32',
    wg_priv: cfg.private_key || '',
    wg_pub: cfg.peers?.[0]?.public_key || '',
  }
  obModal.value = true
}

async function saveOutbound() {
  const f = obForm.value
  let cfg: any = {}
  if (f.protocol === 'wireguard') {
    cfg = {
      type: 'wireguard',
      address: [f.wg_address || '10.0.0.2/32'],
      private_key: f.wg_priv,
      peers: [{ address: f.server, port: Number(f.server_port), public_key: f.wg_pub, allowed_ips: ['0.0.0.0/0', '::/0'] }],
    }
  } else {
    cfg = { type: f.protocol, server: f.server, server_port: Number(f.server_port) }
    if (f.protocol === 'vmess' || f.protocol === 'vless' || f.protocol === 'tuic') cfg.uuid = f.uuid
    if (f.protocol === 'vmess') cfg.security = 'auto'
    if (['trojan', 'shadowsocks', 'hysteria2', 'tuic', 'socks', 'http'].includes(f.protocol) && f.password) cfg.password = f.password
    if (f.protocol === 'shadowsocks') cfg.method = f.method
    if (['socks', 'http'].includes(f.protocol) && f.username) cfg.username = f.username
    if (f.protocol === 'socks') cfg.version = '5'
    if (f.tls_enabled || ['trojan', 'hysteria2', 'tuic'].includes(f.protocol)) {
      cfg.tls = { enabled: true, server_name: f.sni || f.server, insecure: !!f.insecure }
    }
    if (f.transport_type === 'ws') {
      cfg.transport = { type: 'ws', path: f.ws_path || '/' }
    } else if (f.transport_type === 'grpc') {
      cfg.transport = { type: 'grpc', service_name: f.ws_path || 'grpc' }
    }
  }

  const body = {
    name: f.name || `${f.protocol}-${f.server}`,
    tag: f.tag,
    protocol: f.protocol,
    enabled: f.enabled,
    detour_warp: f.detour_warp,
    config_json: JSON.stringify(cfg),
  }
  try {
    if (f.id) await api(`/api/outbounds/${f.id}`, { method: 'PUT', body: JSON.stringify(body) })
    else await api('/api/outbounds', { method: 'POST', body: JSON.stringify(body) })
    obModal.value = false
    notify('出站配置已保存并应用')
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function importOutbounds() {
  try {
    const res = await api<{ imported: number }>('/api/outbounds/import', {
      method: 'POST',
      body: JSON.stringify({ payload: obImportText.value, sub_url: obImportSubURL.value, detour_warp: obImportDetour.value }),
    })
    notify(`成功导入 ${res.imported} 个链式出口节点`)
    obImportModal.value = false
    obImportText.value = ''
    obImportSubURL.value = ''
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function testOutbound(ob: any) {
  try {
    notify(`正在通过 WARP 实测 ${ob.name}...`)
    const res = await api<any>(`/api/outbounds/${ob.id}/test`, { method: 'POST' })
    notify(`实测通过: ${res.exit_ip} (${res.exit_country}) · ${Math.round(res.rtt_ms)}ms`)
    await loadAll()
  } catch (e: any) {
    notify(`实测失败: ${e.message}`)
    await loadAll()
  }
}

async function deleteOutbound(id: number) {
  await api(`/api/outbounds/${id}`, { method: 'DELETE' })
  await loadAll()
}

async function saveGroup() {
  const f = grpForm.value
  const body = {
    name: f.name, tag: f.tag, type: f.type,
    member_tags_json: JSON.stringify(f.member_tags),
    default_tag: f.default_tag || f.member_tags[0] || '',
    test_url: 'https://www.gstatic.com/generate_204',
    interval_sec: 300,
  }
  if (f.id) await api(`/api/outbound-groups/${f.id}`, { method: 'PUT', body: JSON.stringify(body) })
  else await api('/api/outbound-groups', { method: 'POST', body: JSON.stringify(body) })
  grpModal.value = false
  notify('策略组已保存')
  await loadAll()
}

// Inbounds
async function openNewInbound() {
  const u = await api<{ uuid: string }>('/api/tools/gen-uuid', { method: 'POST' })
  inForm.value = {
    id: 0, name: 'VMess-WARP', tag: '', protocol: 'vmess', listen: '0.0.0.0', port: 20443,
    external_host: '', external_port: 0, enabled: true, target_outbound_tag: 'warp-transport',
    uuid: u.uuid, password: u.uuid.slice(0, 12), method: 'aes-128-gcm',
    tls_enabled: false, sni: '', transport_type: 'tcp', ws_path: '/ws',
    reality_enabled: false, reality_priv: '', reality_pub: '', reality_sid: '',
  }
  inModal.value = true
}

function editInbound(inb: any) {
  const cfg = JSON.parse(inb.config_json || '{}')
  const users = JSON.parse(inb.users_json || '[]')
  const u0 = users[0] || {}
  inForm.value = {
    id: inb.id, name: inb.name, tag: inb.tag, protocol: inb.protocol, listen: inb.listen, port: inb.port,
    external_host: inb.external_host, external_port: inb.external_port, enabled: inb.enabled,
    target_outbound_tag: inb.target_outbound_tag,
    uuid: u0.uuid || '', password: u0.password || cfg.password || '', method: cfg.method || 'aes-128-gcm',
    tls_enabled: !!cfg.tls?.enabled, sni: cfg.tls?.server_name || '',
    transport_type: cfg.transport?.type || 'tcp', ws_path: cfg.transport?.path || '/ws',
    reality_enabled: !!cfg.tls?.reality?.enabled,
    reality_priv: cfg.tls?.reality?.private_key || '',
    reality_pub: cfg.reality_public_key || '',
    reality_sid: (cfg.tls?.reality?.short_id && cfg.tls.reality.short_id[0]) || '',
  }
  inModal.value = true
}

async function genRealityForInbound() {
  const res = await api<any>('/api/tools/gen-reality', { method: 'POST' })
  inForm.value.reality_priv = res.private_key
  inForm.value.reality_pub = res.public_key
  inForm.value.reality_sid = res.short_id
  inForm.value.reality_enabled = true
  inForm.value.tls_enabled = true
  if (!inForm.value.sni) inForm.value.sni = 'www.apple.com'
}

async function saveInbound() {
  const f = inForm.value
  const cfg: any = {}
  let users: any[] = []
  if (f.protocol === 'vmess' || f.protocol === 'vless') {
    users = [{ uuid: f.uuid }]
    if (f.protocol === 'vless' && f.reality_enabled) users[0].flow = 'xtls-rprx-vision'
  } else if (f.protocol === 'trojan' || f.protocol === 'hysteria2') {
    users = [{ password: f.password }]
  } else if (f.protocol === 'tuic') {
    users = [{ uuid: f.uuid, password: f.password }]
  } else if (f.protocol === 'shadowsocks') {
    cfg.method = f.method
    cfg.password = f.password
  } else if (f.protocol === 'mixed' && f.password) {
    users = [{ username: 'user', password: f.password }]
  }

  if (f.tls_enabled || ['trojan', 'hysteria2', 'tuic'].includes(f.protocol)) {
    cfg.tls = { enabled: true, server_name: f.sni || status.value?.external_host || 'localhost' }
    if (f.reality_enabled && f.protocol === 'vless') {
      cfg.tls.reality = {
        enabled: true,
        handshake: { server: f.sni || 'www.apple.com', server_port: 443 },
        private_key: f.reality_priv,
        short_id: [f.reality_sid],
      }
      cfg.reality_public_key = f.reality_pub
    }
  }
  if (f.transport_type === 'ws') {
    cfg.transport = { type: 'ws', path: f.ws_path || '/' }
  } else if (f.transport_type === 'grpc') {
    cfg.transport = { type: 'grpc', service_name: f.ws_path || 'grpc' }
  }

  const body = {
    name: f.name, tag: f.tag, protocol: f.protocol, listen: f.listen, port: Number(f.port),
    external_host: f.external_host, external_port: Number(f.external_port || 0),
    enabled: f.enabled, target_outbound_tag: f.target_outbound_tag,
    config_json: JSON.stringify(cfg), users_json: JSON.stringify(users),
  }
  try {
    if (f.id) await api(`/api/inbounds/${f.id}`, { method: 'PUT', body: JSON.stringify(body) })
    else await api('/api/inbounds', { method: 'POST', body: JSON.stringify(body) })
    inModal.value = false
    notify('入站节点已保存并应用')
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function deleteInbound(id: number) {
  await api(`/api/inbounds/${id}`, { method: 'DELETE' })
  await loadAll()
}

async function openShare(inb: any) {
  try {
    const res = await api<{ uri: string }>(`/api/inbounds/${inb.id}/share`)
    shareTitle.value = inb.name
    shareURI.value = res.uri
    shareQR.value = await QRCode.toDataURL(res.uri, { width: 220, margin: 1 })
    shareModal.value = true
  } catch (e: any) { notify(e.message) }
}

async function copyText(t: string) {
  await navigator.clipboard.writeText(t)
  notify('已复制到剪贴板')
}

async function saveSysConfig() {
  try {
    if (sysConfig.value?.warp) {
      sysConfig.value.warp.wg_reserved = parseWGReservedText(wgReservedText.value)
    }
    await api('/api/config', { method: 'PUT', body: JSON.stringify(sysConfig.value) })
    notify('系统设置已保存')
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function saveStrategyConfig() {
  if (!sysConfig.value) return
  try {
    if (sysConfig.value.warp) {
      sysConfig.value.warp.wg_reserved = parseWGReservedText(wgReservedText.value)
    }
    sysConfig.value.scanner.colos = splitListText(colosText.value)
    sysConfig.value.scanner.exclude_colos = splitListText(excludeColosText.value)
    sysConfig.value.scanner.preferred_colos = splitListText(preferredColosText.value)
    sysConfig.value.scanner.ip_blacklist = splitListText(blacklistText.value)
    sysConfig.value.scanner.post_pool_speed_test.force_test_list = splitListText(forceTestText.value)
    sysConfig.value.scanner.post_pool_speed_test.exempt_list = splitListText(exemptText.value)
    await api('/api/config', { method: 'PUT', body: JSON.stringify(sysConfig.value) })
    notify('全部优选策略与配置已保存并应用（多槽位隧道同步更新）')
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function applyThreeLists() {
  try {
    const res = await api<any>('/api/scanner/lists', {
      method: 'PUT',
      body: JSON.stringify({
        ip_blacklist: splitListText(blacklistText.value),
        force_test_list: splitListText(forceTestText.value),
        exempt_list: splitListText(exemptText.value),
      }),
    })
    notify(`三名单已去重并生效（立即踢出 ${res.evicted} 条黑名单记录）`)
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function clearThreeLists() {
  if (!confirm('确认清空 黑名单 / 强测名单 / 豁免名单 并恢复被封禁 IP 为候选节点？')) return
  try {
    await api('/api/scanner/lists/clear', { method: 'POST' })
    notify('三名单已全部清空')
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function triggerPostSpeedTest() {
  try {
    await api('/api/scanner/post-speedtest', { method: 'POST' })
    notify('已启动入池后逐个带宽复测')
  } catch (e: any) { notify(e.message) }
}

async function changePasswords() {
  try {
    await api('/api/auth/password', { method: 'POST', body: JSON.stringify(passForm.value) })
    passForm.value = { old_password: '', new_password: '', cli_password: '' }
    notify('密码修改成功')
  } catch (e: any) { notify(e.message) }
}

async function checkUpdate() {
  try {
    updateInfo.value = await api('/api/system/check-update')
  } catch (e: any) { notify(e.message) }
}

function slotBadge(state: string) {
  if (state === 'ready') return 'badge-green'
  if (state === 'starting' || state === 'draining') return 'badge-amber'
  if (state === 'unhealthy') return 'badge-red'
  return 'badge-muted'
}

function egressLabel(mode: string) {
  if (mode === 'ipv4') return '仅 IPv4'
  if (mode === 'ipv6') return '仅 IPv6'
  return '双栈 (IPv4+IPv6)'
}
</script>

<template>
  <!-- Login Screen -->
  <div v-if="!token" style="min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;">
    <div class="card" style="width:100%;max-width:380px;padding:28px;">
      <h2 style="margin:0 0 6px;">WARP Chain 控制台</h2>
      <p class="muted" style="margin:0 0 18px;font-size:13px;">多槽位延迟优先优选 · WireGuard + MASQUE · 链式代理枢纽</p>
      <div class="form-row">
        <label>用户名</label>
        <input class="input" v-model="loginUser" @keyup.enter="doLogin" />
      </div>
      <div class="form-row">
        <label>管理密码</label>
        <input class="input" type="password" v-model="loginPass" @keyup.enter="doLogin" />
      </div>
      <p v-if="loginErr" style="color:var(--red);font-size:13px;">{{ loginErr }}</p>
      <button class="btn btn-primary" style="width:100%;margin-top:8px;" @click="doLogin">登录面板</button>
    </div>
  </div>

  <!-- Main App -->
  <div v-else class="container">
    <header class="flex between wrap gap-3" style="margin-bottom:18px;">
      <div>
        <h2 style="margin:0;font-size:20px;">WARP Chain Panel</h2>
        <div class="muted" style="font-size:12px;">
          {{ status?.runtime?.version }} · {{ status?.external_host }} ·
          <span v-if="status?.runtime?.singbox?.running" style="color:#4ade80;">sing-box 运行中</span>
          <span v-else style="color:#f87171;">sing-box 未运行</span> ·
          <span v-if="wsConnected" style="color:#38bdf8;">● WS 实时监控</span>
          <span v-else style="color:#fbbf24;">○ WS 重连中...</span> ·
          <span class="badge badge-muted" style="padding:1px 6px;font-size:11px;">NIC 隔离保护已启用</span>
        </div>
      </div>
      <div class="flex gap-2 wrap">
        <button class="btn" :class="{ 'btn-primary': tab==='dashboard' }" @click="tab='dashboard'">总览与实时池</button>
        <button class="btn" :class="{ 'btn-primary': tab==='pool' }" @click="tab='pool';reloadEndpoints()">优选与节点管理</button>
        <button class="btn" :class="{ 'btn-primary': tab==='outbounds' }" @click="tab='outbounds'">链式代理出口</button>
        <button class="btn" :class="{ 'btn-primary': tab==='inbounds' }" @click="tab='inbounds'">入站节点管理</button>
        <button class="btn" :class="{ 'btn-primary': tab==='settings' }" @click="tab='settings'">系统与日志</button>
        <button class="btn btn-danger" @click="logout">退出</button>
      </div>
    </header>

    <!-- TAB 1: DASHBOARD & LIVE MULTI-SLOT POOL -->
    <div v-if="tab==='dashboard'" class="grid" style="gap:16px;">
      <!-- WARP Registration Banner if missing -->
      <div v-if="status && (!status.runtime.warp_registered || !status.runtime.wg_registered)" class="card" style="border-color:var(--amber);">
        <div class="flex between wrap gap-3">
          <div>
            <strong>{{ !status.runtime.warp_registered ? '尚未注册 Cloudflare WARP 设备' : 'MASQUE 已就绪，可选一键同步 WireGuard UDP 凭据' }}</strong>
            <div class="muted" style="font-size:13px;">注册后自动激活多槽位 WARP 实时隧道与双栈出口；仅监听本机回环 <span class="mono">127.0.0.1</span>，不影响 Tailscale 及主机网卡路由。</div>
          </div>
          <div class="flex gap-2 wrap">
            <template v-if="!status.runtime.warp_registered">
              <input class="input" style="width:170px;" v-model="warpLicense" placeholder="可选 License Key" />
              <input class="input" style="width:170px;" v-model="warpTeamJWT" placeholder="可选 Team JWT" />
              <button class="btn btn-primary" @click="registerWARP">注册 MASQUE</button>
            </template>
            <button v-if="!status.runtime.wg_registered" class="btn" @click="registerWG">注册/同步 WG 凭据</button>
          </div>
        </div>
      </div>

      <!-- 4-Step Pipeline Status Bar -->
      <div class="card">
        <div class="flex between wrap gap-2" style="margin-bottom:10px;">
          <div>
            <strong>自动优选与实时接管流水线</strong>
            <span class="muted" style="font-size:12px;margin-left:8px;">
              选主策略: <strong>{{ sysConfig?.scanner?.selection_mode==='score' ? '综合评分优先' : '延迟最低优先' }}</strong> ·
              出口栈: <strong>{{ egressLabel(sysConfig?.warp?.egress_ip_mode || 'dual') }}</strong>
            </span>
          </div>
          <div class="flex gap-2 wrap">
            <button class="btn btn-sm btn-primary" :disabled="status?.runtime?.scan?.running" @click="startScan(!!sysConfig?.scanner?.speed_test?.enabled)">一键优选</button>
            <button class="btn btn-sm" :disabled="status?.runtime?.scan?.running" @click="startScan(true)">含测速深扫</button>
            <button class="btn btn-sm btn-danger" v-if="status?.runtime?.scan?.running" @click="stopScan">停止扫描</button>
            <button class="btn btn-sm" @click="reconcileSlots">重整实时槽位</button>
          </div>
        </div>
        <div class="pipeline">
          <div class="pipe-step" :class="{ active: pipelineStage===1, done: pipelineStage>1 }">
            <div style="font-size:12px;font-weight:600;">① 发现可用节点</div>
            <div class="muted" style="font-size:12px;">
              {{ status?.runtime?.scan?.running && pipelineStage===1 ? `${status.runtime.scan.phase} (${status.runtime.scan.done}/${status.runtime.scan.total||'?'})` : `WG + MASQUE 探测 (${status?.runtime?.scan?.discovered || 0} 条)` }}
            </div>
          </div>
          <div class="pipe-step" :class="{ active: pipelineStage===2, done: pipelineStage>2 }">
            <div style="font-size:12px;font-weight:600;">② 带宽门槛过滤</div>
            <div class="muted" style="font-size:12px;">
              {{ status?.runtime?.scan?.running && pipelineStage===2 ? `测速验证 (${status.runtime.scan.done}/${status.runtime.scan.total})` : `门槛 ≥ ${sysConfig?.scanner?.speed_test?.min_mbps ?? 2} Mbps` }}
            </div>
          </div>
          <div class="pipe-step" :class="{ active: pipelineStage===3, done: pipelineStage>3 }">
            <div style="font-size:12px;font-weight:600;">③ 多槽位实时并发池</div>
            <div class="muted" style="font-size:12px;">
              就绪 {{ readySlotsCount }}/{{ status?.runtime?.slots?.length || 5 }} 槽位 · 健康池 {{ status?.runtime?.pool?.healthy_pool_count ?? 0 }}/{{ status?.runtime?.pool?.pool_target_size ?? 10 }}
            </div>
          </div>
          <div class="pipe-step" :class="{ active: pipelineStage===4, done: pipelineStage===4 }">
            <div style="font-size:12px;font-weight:600;">④ 最优节点无缝接管</div>
            <div class="muted mono" style="font-size:12px;">
              {{ status?.runtime?.active_endpoint ? `${status.runtime.active_endpoint.ip}:${status.runtime.active_endpoint.port}` : '待激活' }}
            </div>
          </div>
        </div>
        <div v-if="status?.runtime?.scan?.running" style="margin-top:10px;">
          <div class="flex between" style="font-size:12px;color:#fbbf24;margin-bottom:4px;">
            <span>扫描中: <strong>{{ status.runtime.scan.phase }}</strong> {{ status.runtime.scan.current_target }}</span>
            <span>{{ status.runtime.scan.done }}/{{ status.runtime.scan.total || '?' }} · 发现 {{ status.runtime.scan.discovered }}</span>
          </div>
          <div style="height:5px;border-radius:999px;background:rgba(255,255,255,.1);overflow:hidden;">
            <div :style="{width: status.runtime.scan.total ? Math.min(100, (status.runtime.scan.done/status.runtime.scan.total)*100)+'%' : '35%', height:'100%', background:'#fbbf24', transition:'width .3s'}"></div>
          </div>
        </div>
      </div>

      <!-- KPI Cards -->
      <div class="grid grid-4">
        <div class="card">
          <div class="flex between gap-2">
            <span class="muted" style="font-size:12px;">{{ isKernelWGHostEgress(status?.runtime) ? '代理池主用 Endpoint' : '当前主用 Endpoint' }}</span>
            <span class="badge" :class="status?.runtime?.active_endpoint?.transport==='wg'?'badge-green':'badge-blue'">
              {{ status?.runtime?.active_endpoint?.transport?.toUpperCase() || '-' }}
            </span>
          </div>
          <div class="mono break-all" style="font-size:15px;font-weight:700;margin:6px 0;">
            {{ status?.runtime?.active_endpoint ? `${status.runtime.active_endpoint.ip}:${status.runtime.active_endpoint.port}` : '未连接' }}
          </div>
          <div class="flex gap-2 wrap">
            <span class="badge badge-green" v-if="status?.runtime?.colo">{{ status.runtime.colo }}</span>
            <span class="badge badge-muted">{{ sysConfig?.scanner?.selection_mode==='score' ? '评分优先' : '延迟优先' }}</span>
          </div>
        </div>

        <div class="card">
          <div class="flex between gap-2">
            <span class="muted" style="font-size:12px;">实时隧道延迟 / 带宽</span>
            <button class="btn btn-sm" @click="measureActiveSpeed">实测带宽</button>
          </div>
          <div style="font-size:18px;font-weight:700;margin:6px 0;">
            {{ status?.runtime?.active_endpoint?.tun_rtt_ms ? `${status.runtime.active_endpoint.tun_rtt_ms.toFixed(1)} ms` : '-' }}
            <span style="color:#4ade80;font-size:14px;"> · {{ status?.runtime?.active_endpoint?.speed_mbps ? status.runtime.active_endpoint.speed_mbps.toFixed(1)+' Mbps' : '待测' }}</span>
          </div>
          <div class="muted" style="font-size:12px;">
            抖动 {{ status?.runtime?.active_endpoint?.jitter_ms?.toFixed(1) ?? '0' }}ms ·
            丢包 {{ status?.runtime?.active_endpoint?.loss_pct ?? 0 }}% ·
            分 {{ status?.runtime?.active_endpoint?.score?.toFixed(1) || '-' }}
          </div>
        </div>

        <div class="card">
          <div class="flex between gap-2">
            <span class="muted" style="font-size:12px;">WARP 出口双栈地址</span>
            <span class="badge badge-blue">{{ egressLabel(sysConfig?.warp?.egress_ip_mode || 'dual') }}</span>
          </div>
          <div class="mono break-all" style="font-size:13px;font-weight:600;margin:6px 0 2px;">
            v4: {{ status?.runtime?.exit_ipv4 || status?.runtime?.exit_ip || '探测中...' }}
          </div>
          <div class="mono break-all muted" style="font-size:12px;margin-bottom:8px;">
            v6: {{ status?.runtime?.exit_ipv6 || (sysConfig?.warp?.egress_ip_mode==='ipv4' ? '已禁用(仅v4)' : '探测中...') }}
          </div>
          <div v-if="status?.runtime?.host_egress_active && status?.runtime?.host_egress_endpoint" class="mono break-all" style="font-size:11px;color:#4ade80;margin-bottom:6px;">
            warp0 节点: {{ status.runtime.host_egress_endpoint }}<template v-if="status?.runtime?.host_egress_mtu"> · MTU {{ status.runtime.host_egress_mtu }}</template>
          </div>
          <div class="flex between wrap gap-2" style="padding-top:6px;border-top:1px solid var(--border);">
            <span
              class="badge"
              :class="status?.runtime?.host_egress_engine==='kernel_wg' ? 'badge-green' : (status?.runtime?.host_egress_active ? 'badge-blue' : (status?.runtime?.host_egress_enabled ? 'badge-amber' : 'badge-muted'))"
              :title="status?.runtime?.host_egress_endpoint ? `宿主机出口节点: ${status.runtime.host_egress_endpoint}` : '自动绕过 Tailscale、SSH 入站回程、局域网与本地回环'"
            >
              {{ hostEgressEngineText(status?.runtime) }}
            </span>
            <div class="flex gap-1 wrap">
              <button
                v-if="status?.runtime?.kernel_wg && !status.runtime.kernel_wg.supported && status.runtime.kernel_wg.can_auto_repair"
                class="btn btn-sm"
                :disabled="kernelRepairBusy || status?.runtime?.kernel_wg?.repairing"
                @click="repairKernelWG"
              >
                {{ (kernelRepairBusy || status?.runtime?.kernel_wg?.repairing) ? '修复中...' : '一键修复内核 WG' }}
              </button>
              <button
                class="btn btn-sm"
                :class="status?.runtime?.host_egress_enabled ? 'btn-danger' : 'btn-primary'"
                :disabled="hostEgressBusy"
                @click="toggleHostEgress"
              >
                {{ hostEgressBusy ? '切换中...' : (status?.runtime?.host_egress_enabled ? '关闭宿主机默认出口' : '设为 VPS 默认出口') }}
              </button>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="muted" style="font-size:12px;">实时速率 & 并发槽位</div>
          <div style="font-size:16px;font-weight:700;margin:6px 0;">
            ↑ {{ formatRate(traffic.up_bps) }} / ↓ {{ formatRate(traffic.down_bps) }}
          </div>
          <div class="muted" style="font-size:12px;">
            连接 {{ connections.connections?.length || 0 }} ·
            在线槽位 {{ readySlotsCount }}/{{ status?.runtime?.slots?.length || 0 }} ·
            冷却 {{ status?.runtime?.pool?.cooldown_pool_count ?? 0 }}
          </div>
        </div>
      </div>

      <!-- Streaming & AI Unlock Monitor Card -->
      <div class="card">
        <div class="flex between wrap gap-2" style="margin-bottom:10px;">
          <div class="flex gap-2 wrap">
            <strong>流媒体 / AI 服务解锁监控（IPv4 + IPv6 双栈独立探测）</strong>
            <label v-if="sysConfig?.scanner?.unlock_monitor" class="badge" :class="sysConfig.scanner.unlock_monitor.enabled ? 'badge-green' : 'badge-muted'" style="cursor:pointer;">
              <input type="checkbox" v-model="sysConfig.scanner.unlock_monitor.enabled" @change="toggleUnlockEnabled" />
              {{ sysConfig.scanner.unlock_monitor.enabled ? (sysConfig.scanner.unlock_monitor.realtime_event ? '实时监控已启用' : '已启用定时监控') : '解锁监控已关闭' }}
            </label>
            <span
              class="badge"
              :class="isKernelWGHostEgress(status?.runtime) ? 'badge-purple' : 'badge-blue'"
              :title="status?.runtime?.unlock?.endpoint || status?.runtime?.host_egress_endpoint || ''"
            >
              监测出口: {{ isKernelWGHostEgress(status?.runtime) ? '宿主机 warp0' : '代理池主槽位' }}
            </span>
            <select
              v-if="sysConfig?.scanner?.unlock_monitor"
              class="input"
              style="width:auto;padding:2px 8px;font-size:12px;height:26px;"
              v-model="sysConfig.scanner.unlock_monitor.stack_policy"
              @change="changeStackPolicy"
            >
              <option value="either">双栈任一达标即可</option>
              <option value="both">要求双栈同时达标</option>
              <option value="ipv4">仅要求 IPv4 达标</option>
              <option value="ipv6">仅要求 IPv6 达标</option>
            </select>
            <span v-if="status?.runtime?.unlock?.checked_at" class="badge" :class="status.runtime.unlock.required_passed ? 'badge-green' : 'badge-amber'">
              {{ status.runtime.unlock.required_passed ? '必选服务已达标' : `未达标 (连续 ${status.runtime.unlock.fail_streak} 次)` }}
            </span>
            <span
              v-if="status?.runtime?.unlock?.backoff_until && status.runtime.unlock.backoff_until * 1000 > Date.now()"
              class="badge badge-amber"
              :title="status.runtime.unlock.backoff_reason || '目标站限流保护中'"
            >
              防风控退避中 (至 {{ formatTime(status.runtime.unlock.backoff_until) }})
            </span>
          </div>
          <div class="flex gap-2 wrap">
            <label class="muted" style="font-size:12px;display:flex;align-items:center;gap:4px;">
              <input type="checkbox" v-model="unlockRefreshAllowReg" /> 重注册免费账号换IP
            </label>
            <button class="btn btn-sm btn-primary" :disabled="status?.runtime?.unlock?.running" @click="runUnlockCheck(true)">
              {{ status?.runtime?.unlock?.running ? '检测中...' : '立即检测全部' }}
            </button>
            <button class="btn btn-sm" :disabled="status?.runtime?.unlock?.refreshing" @click="refreshUnlockExit">
              {{ status?.runtime?.unlock?.refreshing ? '重获取中...' : '重新获取 WARP 出口' }}
            </button>
          </div>
        </div>

        <div class="form-grid-3">
          <div
            v-for="s in (status?.runtime?.unlock?.services || [])"
            :key="s.id"
            style="background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:10px 12px;min-width:0;"
            :style="{ borderColor: isUnlockRequired(s.id) ? 'rgba(56,189,248,0.45)' : 'var(--border)' }"
          >
            <div class="flex between gap-2" style="margin-bottom:6px;">
              <strong style="font-size:13px;">{{ s.name }}</strong>
              <span class="badge" :class="unlockBadge(s.status)">{{ unlockStatusLabel(s) }}</span>
            </div>
            <div class="flex gap-2 wrap" style="margin-bottom:6px;">
              <span class="badge" style="font-size:10px;padding:2px 6px;" :class="unlockBadge(s.ipv4?.status)" :title="s.ipv4?.detail || ''">
                {{ stackPillText('v4', s.ipv4) }}
              </span>
              <span class="badge" style="font-size:10px;padding:2px 6px;" :class="unlockBadge(s.ipv6?.status)" :title="s.ipv6?.detail || ''">
                {{ stackPillText('v6', s.ipv6) }}
              </span>
            </div>
            <div class="flex between gap-2">
              <span class="muted ellipsis" style="font-size:11px;max-width:130px;" :title="s.detail">{{ s.latency_ms ? `${s.latency_ms}ms` : (s.category==='ai' ? 'AI 服务' : '流媒体') }}</span>
              <button
                class="btn btn-sm"
                style="padding:2px 7px;font-size:11px;"
                :class="isUnlockRequired(s.id) ? 'btn-primary' : ''"
                @click="toggleUnlockRequired(s.id)"
              >
                {{ isUnlockRequired(s.id) ? '✓ 必选监测' : '+ 设为必选' }}
              </button>
            </div>
          </div>
        </div>

        <div class="muted flex between wrap gap-2" style="font-size:12px;margin-top:8px;">
          <span>
            点击各卡片右下角可多选需要保障解锁的服务（当前已选: {{ (sysConfig?.scanner?.unlock_monitor?.required_services || []).join(', ') || '无' }}）
          </span>
          <span v-if="status?.runtime?.unlock?.last_refresh_result || status?.runtime?.unlock?.checked_at">
            上次检测: {{ status?.runtime?.unlock?.checked_at ? formatTime(status.runtime.unlock.checked_at) : '-' }}
            <template v-if="status?.runtime?.unlock?.last_trigger_reason"> [{{ status.runtime.unlock.last_trigger_reason }}]</template>
            <template v-if="status?.runtime?.unlock?.endpoint"> · 节点: {{ status.runtime.unlock.endpoint }}</template>
            <template v-if="status?.runtime?.unlock?.last_refresh_result"> · {{ status.runtime.unlock.last_refresh_result }}</template>
          </span>
        </div>
      </div>

      <!-- Multi-Slot Live WARP Tunnel Pool (sorted by real-time latency) -->
      <div class="card">
        <div class="flex between wrap gap-2" style="margin-bottom:10px;">
          <div>
            <strong>多槽位实时 WARP 隧道池（参考 cfnat-linux 多槽位常驻架构 · 按实时延迟升序）</strong>
            <div class="muted" style="font-size:12px;">所有就绪槽位每 {{ sysConfig?.scanner?.latency_monitor_interval_sec ?? 10 }}s 并发真穿透测延；低于主用 {{ sysConfig?.scanner?.switch_latency_delta_ms ?? 15 }}ms 且过防抖冷却即 0ms 无缝接管。</div>
          </div>
          <span class="badge badge-muted">全部回环监听 127.0.0.1:{{ sysConfig?.warp?.base_slot_port ?? 10801 }}~{{ (sysConfig?.warp?.base_slot_port ?? 10801) + (status?.runtime?.slots?.length || 5) - 1 }}</span>
        </div>
        <div
          v-if="isKernelWGHostEgress(status?.runtime)"
          class="flex between wrap gap-2"
          style="background:rgba(168,85,247,0.08);border:1px solid rgba(168,85,247,0.3);border-radius:8px;padding:8px 12px;margin-bottom:10px;font-size:12px;"
        >
          <div class="flex gap-2 wrap" style="align-items:center;">
            <span class="badge badge-purple">宿主机全局出口 (warp0)</span>
            <span class="mono break-all" style="font-weight:600;">{{ status?.runtime?.host_egress_endpoint || '同步中...' }}</span>
            <span v-if="status?.runtime?.host_egress_mtu" class="badge badge-muted">MTU {{ status.runtime.host_egress_mtu }}{{ sysConfig?.warp?.host_egress_auto_mtu ? ' (自动)' : '' }}</span>
          </div>
          <span class="muted">
            {{ isHostEgressSameAsPrimary ? '当前与代理池主槽位一致 · 常规槽位轮换时 warp0 保持粘性不中断' : '与代理池主槽位已解耦 · 保持粘性防断流（点击「切为主用」或「同步到 warp0」可手动对齐）' }}
          </span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>槽位 / 角色</th>
                <th>目标 Endpoint</th>
                <th>协议 / 引擎</th>
                <th>机房</th>
                <th>实时隧道延迟</th>
                <th>实测带宽</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(sl, idx) in sortedLiveSlots" :key="sl.index">
                <td>
                  <span class="mono">{{ sl.tag }}</span>
                  <span v-if="sl.role==='primary'" class="badge badge-green" style="margin-left:6px;">
                    #{{ idx + 1 }} {{ isKernelWGHostEgress(status?.runtime) ? '代理池主用' : '主用生效' }}
                  </span>
                  <span v-else-if="sl.state==='ready'" class="badge badge-blue" style="margin-left:6px;">#{{ idx + 1 }} 实时池</span>
                  <span v-if="isSlotHostEgress(sl)" class="badge badge-purple" style="margin-left:6px;">宿主机 warp0</span>
                </td>
                <td class="mono">{{ sl.endpoint ? `${sl.endpoint.ip}:${sl.endpoint.port}` : '-' }}</td>
                <td>
                  <span v-if="sl.endpoint" class="badge" :class="sl.endpoint.transport==='wg'?'badge-green':sl.endpoint.transport==='h3'?'badge-purple':'badge-blue'">
                    {{ sl.endpoint.transport.toUpperCase() }}
                  </span>
                  <span v-if="sl.engine" class="muted" style="font-size:11px;margin-left:4px;">{{ sl.engine }}</span>
                </td>
                <td>{{ sl.endpoint?.colo || '-' }}</td>
                <td>
                  <strong>{{ sl.endpoint?.tun_rtt_ms ? sl.endpoint.tun_rtt_ms.toFixed(1)+' ms' : '-' }}</strong>
                </td>
                <td style="color:#4ade80;">{{ sl.endpoint?.speed_mbps ? sl.endpoint.speed_mbps.toFixed(1)+' Mbps' : '-' }}</td>
                <td><span class="badge" :class="slotBadge(sl.state)">{{ sl.state }}</span></td>
                <td>
                  <button
                    v-if="sl.endpoint && sl.role!=='primary'"
                    class="btn btn-sm btn-green"
                    :title="isKernelWGHostEgress(status?.runtime) ? '切为代理池主用，并同步切换宿主机 warp0 出口' : '切为当前流量主出口'"
                    @click="epAction(sl.endpoint.id, 'activate')"
                  >
                    切为主用
                  </button>
                  <template v-else-if="sl.role==='primary'">
                    <template v-if="isKernelWGHostEgress(status?.runtime)">
                      <span v-if="isSlotHostEgress(sl)" class="muted" style="font-size:12px;">代理池 + warp0 出口</span>
                      <span v-else class="flex gap-1 wrap" style="align-items:center;">
                        <span class="muted" style="font-size:12px;">代理池主出口</span>
                        <button
                          v-if="sl.endpoint?.transport==='wg'"
                          class="btn btn-sm"
                          style="padding:2px 7px;font-size:11px;"
                          title="将此 WG 槽位同步设为宿主机 warp0 出口"
                          @click="epAction(sl.endpoint.id, 'activate')"
                        >
                          同步到 warp0
                        </button>
                      </span>
                    </template>
                    <span v-else class="muted" style="font-size:12px;">当前流量出口</span>
                  </template>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Real-time Sparklines + Recent Switch History -->
      <div class="grid grid-2">
        <div class="card flex between gap-3">
          <div>
            <div class="muted" style="font-size:12px;">主用隧道实时延迟趋势 (近 60s)</div>
            <div style="font-size:20px;font-weight:700;color:#38bdf8;">
              {{ rttHistory.length ? rttHistory[rttHistory.length - 1].toFixed(1) + ' ms' : '-' }}
            </div>
            <div class="muted" style="font-size:12px;margin-top:4px;">总流量 ↑ {{ formatBytes(connections.uploadTotal) }} / ↓ {{ formatBytes(connections.downloadTotal) }}</div>
          </div>
          <svg width="200" height="44" style="flex-shrink:0;overflow:visible;">
            <polyline v-if="rttHistory.length > 1" fill="none" stroke="#38bdf8" stroke-width="2" :points="sparklinePoints(rttHistory, 200, 44)" />
          </svg>
        </div>

        <div class="card">
          <div class="flex between" style="margin-bottom:6px;">
            <strong style="font-size:13px;">最近主用切换记录</strong>
            <span class="muted" style="font-size:12px;">共 {{ switchEvents.length }} 条</span>
          </div>
          <div style="max-height:76px;overflow-y:auto;font-size:12px;">
            <div v-for="ev in switchEvents.slice(0, 5)" :key="ev.id" class="muted" style="margin-bottom:3px;">
              <span class="mono" style="color:var(--text);">{{ ev.to_endpoint }}</span> · {{ ev.reason }}
            </div>
            <div v-if="!switchEvents.length" class="muted">暂无切换记录</div>
          </div>
        </div>
      </div>

      <!-- Live Connections -->
      <div class="card">
        <div class="flex between" style="margin-bottom:8px;">
          <strong>活跃连接 (Clash API 实时监控)</strong>
          <span class="muted" style="font-size:12px;">当前连接数: {{ connections.connections?.length || 0 }}</span>
        </div>
        <div class="table-wrap" style="max-height:240px;">
          <table>
            <thead><tr><th>目标</th><th>网络</th><th>出口链</th><th>上传/下载</th><th>操作</th></tr></thead>
            <tbody>
              <tr v-for="c in connections.connections?.slice(0, 25)" :key="c.id">
                <td class="mono"><span class="ellipsis" :title="`${c.metadata?.host || c.metadata?.destinationIP}:${c.metadata?.destinationPort}`">{{ c.metadata?.host || c.metadata?.destinationIP }}:{{ c.metadata?.destinationPort }}</span></td>
                <td>{{ c.metadata?.network }}</td>
                <td class="mono"><span class="ellipsis" :title="(c.chains || []).join(' → ')">{{ (c.chains || []).join(' → ') }}</span></td>
                <td>{{ formatBytes(c.upload) }} / {{ formatBytes(c.download) }}</td>
                <td><button class="btn btn-sm btn-danger" @click="api(`/api/connections/${c.id}`,{method:'DELETE'})">断开</button></td>
              </tr>
              <tr v-if="!connections.connections?.length"><td colspan="5" class="muted">暂无活跃连接</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- TAB 2: POOL, ENDPOINTS & UNIFIED STRATEGY -->
    <div v-if="tab==='pool'" class="grid" style="gap:14px;">
      <!-- Sub-navigation & Summary Header -->
      <div class="card flex between wrap gap-3">
        <div class="subtabs">
          <button class="subtab-btn" :class="{ active: poolSubTab==='in_pool' }" @click="switchPoolSubTab('in_pool')">
            实时健康池 ({{ status?.runtime?.pool?.healthy_pool_count ?? 0 }})
          </button>
          <button class="subtab-btn" :class="{ active: poolSubTab==='verified' }" @click="switchPoolSubTab('verified')">
            已验证备用
          </button>
          <button class="subtab-btn" :class="{ active: poolSubTab==='cooldown' }" @click="switchPoolSubTab('cooldown')">
            冷却恢复 ({{ status?.runtime?.pool?.cooldown_pool_count ?? 0 }})
          </button>
          <button class="subtab-btn" :class="{ active: poolSubTab==='raw' }" @click="switchPoolSubTab('raw')">
            原始候选库
          </button>
          <button class="subtab-btn" :class="{ active: poolSubTab==='strategy' }" @click="switchPoolSubTab('strategy')">
            优选策略与三名单
          </button>
        </div>
        <div class="flex gap-2 wrap">
          <select v-if="poolSubTab!=='strategy'" class="input" style="width:155px;" v-model="epTransFilter" @change="reloadEndpoints">
            <option value="all">全部协议</option>
            <option value="wg">WG (WireGuard)</option>
            <option value="h3">H3 (QUIC)</option>
            <option value="h2">H2 (TCP)</option>
          </select>
          <button class="btn btn-primary" :disabled="status?.runtime?.scan?.running" @click="startScan(false)">快速扫描</button>
          <button class="btn" :disabled="status?.runtime?.scan?.running" @click="startScan(true)">含带宽扫描</button>
          <button class="btn" :disabled="status?.runtime?.pool?.post_speed_running" @click="triggerPostSpeedTest">入池后复测</button>
        </div>
      </div>

      <!-- Scan / Post-Speedtest Progress Banner -->
      <div v-if="status?.runtime?.pool?.post_speed_running" class="card" style="border-color:var(--primary);">
        <div class="flex between" style="font-size:13px;color:#38bdf8;">
          <span>入池后逐个带宽复测中: <strong class="mono">{{ status.runtime.pool.post_speed_target }}</strong></span>
          <span>{{ status.runtime.pool.post_speed_done }}/{{ status.runtime.pool.post_speed_total }}</span>
        </div>
      </div>
      <div v-if="status?.runtime?.scan?.running" class="card" style="border-color:var(--amber);">
        <div class="flex between" style="font-size:13px;color:#fbbf24;margin-bottom:6px;">
          <span>优选运行中: <strong>{{ status.runtime.scan.phase }}</strong> {{ status.runtime.scan.current_target }}</span>
          <span>{{ status.runtime.scan.done }}/{{ status.runtime.scan.total || '?' }} · 发现 {{ status.runtime.scan.discovered }}</span>
        </div>
        <div style="height:5px;border-radius:999px;background:rgba(255,255,255,.1);overflow:hidden;">
          <div :style="{width: status.runtime.scan.total ? Math.min(100, (status.runtime.scan.done/status.runtime.scan.total)*100)+'%' : '35%', height:'100%', background:'#fbbf24', transition:'width .3s'}"></div>
        </div>
      </div>

      <!-- Extra maintenance bar only on Raw Candidate Library sub-tab -->
      <div v-if="poolSubTab==='raw'" class="card flex between wrap gap-2">
        <div class="muted" style="font-size:12px;">原始候选库存放尚未探测或未入池的 IP/CIDR 种子（当前展示前 300 条）。</div>
        <div class="flex gap-2 wrap">
          <button class="btn" @click="syncSources">同步 GitHub 源</button>
          <button class="btn" @click="srcModal=true">管理源 ({{ sources.length }})</button>
          <button class="btn" @click="epImportModal=true">导入 IP/CIDR</button>
          <button class="btn" @click="findSNI">Find-SNI</button>
          <button class="btn btn-danger" @click="pruneEndpoints">清理冗余未测节点</button>
        </div>
      </div>

      <!-- Compact 6-Column Endpoint Table -->
      <div v-if="poolSubTab!=='strategy'" class="card table-wrap">
        <table>
          <thead>
            <tr>
              <th>Endpoint</th>
              <th>协议 / 机房</th>
              <th>隧道延迟 (初筛)</th>
              <th>带宽 / 丢包</th>
              <th>评分 / 状态</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="ep in endpoints" :key="ep.id">
              <td class="mono">
                <span v-if="ep.pinned" title="已固定">📌</span>
                {{ ep.ip }}:{{ ep.port }}
                <span v-if="ep.in_pool && ep.pool_role==='exempt'" class="badge badge-blue" style="margin-left:4px;">豁免</span>
                <span v-else-if="ep.in_pool" class="badge badge-green" style="margin-left:4px;">健康池</span>
              </td>
              <td>
                <span class="badge" :class="ep.transport==='wg'?'badge-green':ep.transport==='h3'?'badge-purple':'badge-blue'">
                  {{ ep.transport.toUpperCase() }}
                </span>
                <span class="muted" style="margin-left:6px;">{{ ep.colo || '-' }}</span>
              </td>
              <td>
                <strong>{{ ep.tun_rtt_ms ? ep.tun_rtt_ms.toFixed(1)+' ms' : '-' }}</strong>
                <span v-if="ep.rtt_ms" class="muted" style="font-size:12px;"> ({{ ep.rtt_ms.toFixed(0) }})</span>
              </td>
              <td>
                <span style="color:#4ade80;">{{ ep.speed_mbps ? ep.speed_mbps.toFixed(1)+' Mbps' : '-' }}</span>
                <span class="muted" style="font-size:12px;"> · {{ ep.loss_pct }}%</span>
              </td>
              <td>
                <strong>{{ ep.score ? ep.score.toFixed(1) : '-' }}</strong>
                <span class="badge" style="margin-left:6px;" :class="ep.status==='active'?'badge-green':ep.status==='standby'?'badge-blue':ep.status==='banned'?'badge-red':ep.status==='cooldown'?'badge-amber':'badge-muted'">
                  {{ ep.status }}
                </span>
              </td>
              <td>
                <div class="flex gap-2">
                  <button class="btn btn-sm btn-green" @click="epAction(ep.id, 'activate')">启用</button>
                  <button class="btn btn-sm" @click="epAction(ep.id, 'test')">测速</button>
                  <button class="btn btn-sm" @click="epAction(ep.id, ep.pinned ? 'unpin' : 'pin')">{{ ep.pinned ? '解绑' : '固定' }}</button>
                  <button class="btn btn-sm" @click="viewEpHistory(ep)">曲线</button>
                  <button class="btn btn-sm btn-danger" @click="epAction(ep.id, ep.status==='banned' ? 'unban' : 'ban')">{{ ep.status==='banned' ? '解封' : '拉黑' }}</button>
                </div>
              </td>
            </tr>
            <tr v-if="!endpoints.length"><td colspan="6" class="muted">当前视图暂无符合条件的节点</td></tr>
          </tbody>
        </table>
      </div>

      <!-- Unified Strategy & 3-Lists View (Clean, Zero Clipping) -->
      <div v-if="poolSubTab==='strategy' && sysConfig" class="grid" style="gap:14px;">
        <div class="card flex between wrap gap-3">
          <div>
            <strong>优选策略、多槽位参数与 WARP 双栈总控台</strong>
            <div class="muted" style="font-size:12px;">所有关于 WARP 协议、双栈出口、延迟优先、并发槽位与三名单的配置均在此统一管理并实时生效。</div>
          </div>
          <div class="flex gap-2 wrap">
            <button class="btn btn-primary" @click="saveStrategyConfig">保存并立即生效</button>
            <button class="btn" :disabled="status?.runtime?.scan?.running" @click="startScan(sysConfig.scanner.speed_test.enabled)">按此策略优选</button>
          </div>
        </div>

        <div class="grid grid-2">
          <!-- Card 1: Core WARP Mode, Dual-Stack Egress, Multi-Slot -->
          <div class="card">
            <strong style="display:block;margin-bottom:10px;">1. 核心选主、双栈出口与多槽位控制</strong>
            <div class="form-grid-2">
              <div class="form-row">
                <label>选主排序策略</label>
                <select class="input" v-model="sysConfig.scanner.selection_mode">
                  <option value="latency">延迟最低优先 (推荐)</option>
                  <option value="score">综合评分优先 (带宽+延迟)</option>
                </select>
              </div>
              <div class="form-row">
                <label>WARP 出口 IP 栈（仅隧道内部，绝不改系统路由）</label>
                <select class="input" v-model="sysConfig.warp.egress_ip_mode">
                  <option value="dual">双栈出口 (IPv4 + IPv6)</option>
                  <option value="ipv4">仅 IPv4 出口</option>
                  <option value="ipv6">仅 IPv6 出口</option>
                </select>
              </div>
              <div class="form-row">
                <label>传输协议偏好</label>
                <select class="input" v-model="sysConfig.warp.transport_pref">
                  <option value="auto">自动优选 (WG + MASQUE)</option>
                  <option value="wg">仅 WireGuard UDP (wg)</option>
                  <option value="masque">仅 MASQUE (H3 + H2)</option>
                  <option value="h3">仅 HTTP/3 (QUIC)</option>
                  <option value="h2">仅 HTTP/2 (TCP 443)</option>
                </select>
              </div>
              <div class="form-row">
                <label>本机连接 Endpoint IP 栈</label>
                <select class="input" v-model="sysConfig.warp.ip_mode">
                  <option value="auto">自动探测 (auto)</option>
                  <option value="dual">双栈连接 (dual)</option>
                  <option value="ipv4">仅 IPv4 连接</option>
                  <option value="ipv6">仅 IPv6 连接</option>
                </select>
              </div>
              <div class="form-row">
                <label>常驻实时隧道槽位数 (2~10)</label>
                <input class="input" type="number" min="2" max="10" v-model.number="sysConfig.warp.active_slots" />
              </div>
              <div class="form-row">
                <label>默认 MASQUE SNI</label>
                <input class="input mono" v-model="sysConfig.warp.default_sni" />
              </div>
              <div class="form-row">
                <label>WireGuard MTU (手动/槽位默认, 1280~1440)</label>
                <input class="input" type="number" min="1280" max="1440" v-model.number="sysConfig.warp.wg_mtu" />
              </div>
              <div class="form-row">
                <label>WG Reserved 字节 (可选)</label>
                <div class="flex gap-2">
                  <input class="input mono" v-model="wgReservedText" placeholder="如 12, 34, 56" />
                  <button class="btn btn-sm" @click="registerWG">{{ status?.runtime?.wg_registered ? '同步WG' : '注册WG' }}</button>
                </div>
              </div>
            </div>
            <div style="margin-top:8px;display:grid;gap:6px;">
              <label style="display:flex;align-items:center;gap:6px;font-size:13px;">
                <input type="checkbox" v-model="sysConfig.warp.host_egress_enabled" />
                将 WARP 双栈出口设为 VPS 宿主机默认出口（优先使用内核 WireGuard 极速引擎，自动绕过 Tailscale / SSH / 局域网）
              </label>
              <label style="display:flex;align-items:center;gap:6px;font-size:13px;">
                <input type="checkbox" v-model="sysConfig.warp.auto_repair_kernel" />
                当系统内核缺少 WireGuard 支持时自动修复系统依赖（自动安装 <span class="mono">wireguard-tools</span> / <span class="mono">wireguard-dkms</span>）
              </label>
              <label style="display:flex;align-items:center;gap:6px;font-size:13px;">
                <input type="checkbox" v-model="sysConfig.warp.host_egress_auto_mtu" />
                自动探测并优化宿主机 <span class="mono">warp0</span> 最佳 MTU（配合 TCP MSS 钳位与 <span class="mono">tcp_mtu_probing</span>，异常自动回退 <span class="mono">1280</span>）
              </label>
              <div v-if="status?.runtime?.kernel_wg" class="flex between wrap gap-2 muted" style="font-size:12px;">
                <span>
                  内核状态: {{ status.runtime.kernel_wg.distro_id || 'linux' }} ({{ status.runtime.kernel_wg.kernel_version }}) ·
                  <strong :style="{ color: status.runtime.kernel_wg.supported ? '#4ade80' : '#fbbf24' }">
                    {{ status.runtime.kernel_wg.supported ? '内核 WG 已就绪' : `未就绪 (模块=${status.runtime.kernel_wg.module_available}, wg工具=${status.runtime.kernel_wg.wg_tool_installed})` }}
                  </strong>
                  <template v-if="status.runtime.kernel_wg.last_repair_detail"> · {{ status.runtime.kernel_wg.last_repair_detail }}</template>
                </span>
                <button class="btn btn-sm" :disabled="kernelRepairBusy || status.runtime.kernel_wg.repairing" @click="repairKernelWG">
                  {{ (kernelRepairBusy || status.runtime.kernel_wg.repairing) ? '修复中...' : '检测并修复内核 WG' }}
                </button>
              </div>
            </div>
          </div>

          <!-- Card 2: Pool & Latency Thresholds -->
          <div class="card">
            <strong style="display:block;margin-bottom:10px;">2. 健康池规模与切换防抖参数</strong>
            <div class="flex gap-3 wrap" style="margin-bottom:10px;">
              <label><input type="checkbox" v-model="sysConfig.scanner.enabled" /> 启用自动优选</label>
              <label><input type="checkbox" v-model="sysConfig.scanner.random_ips" /> 随机采样 (random_ips)</label>
              <label><input type="checkbox" v-model="sysConfig.scanner.scan_interval_enabled" /> 定时自动重选</label>
            </div>
            <div class="form-grid-3">
              <div class="form-row"><label>健康池目标数</label><input class="input" type="number" v-model.number="sysConfig.scanner.pool_size" /></div>
              <div class="form-row"><label>低于则重扫下限</label><input class="input" type="number" v-model.number="sysConfig.scanner.min_healthy_count" /></div>
              <div class="form-row"><label>最大延迟 ms</label><input class="input" type="number" v-model.number="sysConfig.scanner.max_latency_ms" /></div>
              <div class="form-row"><label>延迟领先切换阈值 ms</label><input class="input" type="number" v-model.number="sysConfig.scanner.switch_latency_delta_ms" /></div>
              <div class="form-row"><label>评分领先切换 %</label><input class="input" type="number" v-model.number="sysConfig.scanner.switch_score_delta_pct" /></div>
              <div class="form-row"><label>切换冷却 (分钟)</label><input class="input" type="number" v-model.number="sysConfig.scanner.switch_cooldown_min" /></div>
              <div class="form-row"><label>槽位测延周期 (秒)</label><input class="input" type="number" v-model.number="sysConfig.scanner.latency_monitor_interval_sec" /></div>
              <div class="form-row"><label>定时扫描 (分钟)</label><input class="input" type="number" v-model.number="sysConfig.scanner.scan_interval_min" /></div>
              <div class="form-row"><label>失败踢出次数</label><input class="input" type="number" v-model.number="sysConfig.scanner.health_failures" /></div>
            </div>
            <div class="form-grid-3">
              <div class="form-row"><label>机房白名单 colos</label><input class="input mono" v-model="colosText" placeholder="如 HKG, NRT, LAX" /></div>
              <div class="form-row"><label>机房排除 exclude</label><input class="input mono" v-model="excludeColosText" placeholder="如 FRA, AMS" /></div>
              <div class="form-row"><label>优先机房 preferred</label><input class="input mono" v-model="preferredColosText" placeholder="如 HKG, NRT" /></div>
            </div>
          </div>

          <!-- Card 3: Pre/Post SpeedTest & Probes -->
          <div class="card">
            <strong style="display:block;margin-bottom:10px;">3. 带宽门槛、探测模式与黑名单复活</strong>
            <div class="flex gap-3 wrap" style="margin-bottom:10px;">
              <label><input type="checkbox" v-model="sysConfig.scanner.speed_test.enabled" /> 入池前测速过滤</label>
              <label><input type="checkbox" v-model="sysConfig.scanner.post_pool_speed_test.enabled" /> 入池后逐个复测</label>
              <label><input type="checkbox" v-model="sysConfig.scanner.post_pool_speed_test.auto_blacklist" /> 不达标自动拉黑</label>
              <label><input type="checkbox" v-model="sysConfig.scanner.blacklist_speed_test.enabled" /> 黑名单定时复活</label>
            </div>
            <div class="form-grid-3">
              <div class="form-row"><label>入池前最低 Mbps</label><input class="input" type="number" step="0.5" v-model.number="sysConfig.scanner.speed_test.min_mbps" /></div>
              <div class="form-row"><label>入池后最低 Mbps</label><input class="input" type="number" step="0.5" v-model.number="sysConfig.scanner.post_pool_speed_test.min_mbps" /></div>
              <div class="form-row"><label>测速超时 (秒)</label><input class="input" type="number" v-model.number="sysConfig.scanner.speed_test.timeout_sec" /></div>
              <div class="form-row"><label>前筛候选数</label><input class="input" type="number" v-model.number="sysConfig.scanner.speed_test.max_candidates" /></div>
              <div class="form-row"><label>重选探测模式</label>
                <select class="input" v-model="sysConfig.scanner.scan_probe_mode">
                  <option value="masque_tunnel">真实隧道握手</option><option value="tls_mtls">TLS 握手</option><option value="tcp">TCP 1-RTT</option>
                </select>
              </div>
              <div class="form-row"><label>冷却时长 (分钟)</label><input class="input" type="number" v-model.number="sysConfig.scanner.recovery_cooldown_min" /></div>
            </div>
            <div class="form-row"><label>测速 URL</label><input class="input mono" v-model="sysConfig.scanner.speed_test.url" /></div>
          </div>

          <!-- Card 4: Mutually Exclusive 3 Lists -->
          <div class="card">
            <div class="flex between wrap gap-2" style="margin-bottom:8px;">
              <div>
                <strong>4. 三名单互斥管理 (ip_blacklist &gt; force_test &gt; exempt)</strong>
              </div>
              <div class="flex gap-2">
                <button class="btn btn-sm btn-primary" @click="applyThreeLists">应用三名单</button>
                <button class="btn btn-sm btn-danger" @click="clearThreeLists">清空</button>
              </div>
            </div>
            <div class="form-grid-3">
              <div class="form-row">
                <label>黑名单 (支持 CIDR)</label>
                <textarea class="input mono" rows="5" v-model="blacklistText" placeholder="162.159.197.0/28"></textarea>
              </div>
              <div class="form-row">
                <label>强测名单 (必测速)</label>
                <textarea class="input mono" rows="5" v-model="forceTestText" placeholder="162.159.198.207"></textarea>
              </div>
              <div class="form-row">
                <label>豁免名单 (免测直通)</label>
                <textarea class="input mono" rows="5" v-model="exemptText" placeholder="162.159.198.2"></textarea>
              </div>
            </div>
          </div>
        </div>

        <!-- Card 5: Streaming & AI Unlock Monitor Policy -->
        <div class="card">
          <div class="flex between wrap gap-2" style="margin-bottom:10px;">
            <div>
              <strong>5. 流媒体 / AI 解锁监控与自动重获取 WARP 出口策略</strong>
              <div class="muted" style="font-size:12px;">支持关闭功能、自由多选必须解锁的服务；连续失败达到阈值后按「Tier-1 全池并发快筛 → Tier-2 异网段轮换 → Tier-3 可选无损重注册 → Tier-4 后台重优选补库」自动恢复解锁（Tier-1/2 首次失效 0 秒立即触发，全灭短退避 1→3→5 分钟）。</div>
            </div>
            <button class="btn btn-sm btn-primary" @click="runUnlockCheck(true)">立即检测</button>
          </div>
          <div class="flex gap-3 wrap" style="margin-bottom:10px;">
            <label><input type="checkbox" v-model="sysConfig.scanner.unlock_monitor.enabled" /> 启用解锁检测监控总开关</label>
            <label><input type="checkbox" v-model="sysConfig.scanner.unlock_monitor.realtime_event" /> 事件驱动实时监测（切节点 / 出口 IP 变化立即复测）</label>
            <label><input type="checkbox" v-model="sysConfig.scanner.unlock_monitor.switch_gate" /> 切主前解锁门控（延迟优选不切向未解锁槽位）</label>
            <label><input type="checkbox" v-model="sysConfig.scanner.unlock_monitor.auto_refresh" /> 解锁失效自动重新获取 WARP 出口</label>
            <label><input type="checkbox" v-model="sysConfig.scanner.unlock_monitor.auto_reregister" /> 节点轮换均失效时自动重注册免费 WARP 账号 (Tier-3)</label>
            <label><input type="checkbox" v-model="sysConfig.scanner.unlock_monitor.auto_rescan" /> 轮换均失效时自动触发后台重优选补库 (Tier-4)</label>
          </div>
          <div class="form-row">
            <label>自定义多选：必须保障解锁的服务（点击勾选）</label>
            <div class="flex gap-2 wrap">
              <label
                v-for="svc in unlockServiceList"
                :key="svc.id"
                class="badge"
                :class="(sysConfig.scanner.unlock_monitor.required_services || []).includes(svc.id) ? 'badge-blue' : 'badge-muted'"
                style="cursor:pointer;padding:5px 10px;"
              >
                <input type="checkbox" :value="svc.id" v-model="sysConfig.scanner.unlock_monitor.required_services" />
                {{ svc.name }} ({{ svc.cat }})
              </label>
            </div>
          </div>
          <div class="form-grid-3">
            <div class="form-row"><label>双栈解锁判定策略</label>
              <select class="input" v-model="sysConfig.scanner.unlock_monitor.stack_policy">
                <option value="either">IPv4 / IPv6 任一达标即可</option>
                <option value="both">要求 IPv4 + IPv6 双栈同时达标</option>
                <option value="ipv4">仅要求 IPv4 达标</option>
                <option value="ipv6">仅要求 IPv6 达标</option>
              </select>
            </div>
            <div class="form-row"><label>定时检测间隔 (分钟, ≥1)</label><input class="input" type="number" min="1" v-model.number="sysConfig.scanner.unlock_monitor.interval_min" /></div>
            <div class="form-row"><label>触发重新获取条件</label>
              <select class="input" v-model="sysConfig.scanner.unlock_monitor.trigger_mode">
                <option value="any">任一必选失效即触发</option>
                <option value="all">全部必选失效才触发</option>
              </select>
            </div>
            <div class="form-row"><label>连续失效阈值 (次)</label><input class="input" type="number" min="1" v-model.number="sysConfig.scanner.unlock_monitor.fail_threshold" /></div>
            <div class="form-row"><label title="仅限制 Tier-3 免费账号重注册频率；Tier-1/2 换槽位首次 0 秒立即触发">Tier-3 重注册冷却 (分钟)</label><input class="input" type="number" min="1" v-model.number="sysConfig.scanner.unlock_monitor.refresh_cooldown_min" /></div>
            <div class="form-row"><label title="Tier-1~3 均未解锁时，触发后台无测速重优选扫描的最小间隔">Tier-4 重优选冷却 (分钟)</label><input class="input" type="number" min="1" v-model.number="sysConfig.scanner.unlock_monitor.rescan_cooldown_min" /></div>
            <div class="form-row"><label title="严格按此上限抽测数据库异网段节点；Tier-1 并发扫遍全部就绪备用槽位">Tier-2 异网段试探上限 (1~12)</label><input class="input" type="number" min="1" max="12" v-model.number="sysConfig.scanner.unlock_monitor.max_refresh_attempts" /></div>
            <div class="form-row"><label>单服务 HTTP 超时 (秒)</label><input class="input" type="number" min="3" max="20" v-model.number="sysConfig.scanner.unlock_monitor.timeout_sec" /></div>
          </div>
        </div>
      </div>
    </div>

    <!-- TAB 3: OUTBOUNDS -->
    <div v-if="tab==='outbounds'" class="grid" style="gap:16px;">
      <div class="card flex between wrap gap-2">
        <div>
          <strong>链式代理出口节点（支持 VMess / VLESS / Trojan / SS / SOCKS5 / HTTP / Hysteria2 / TUIC / WireGuard）</strong>
          <div class="muted" style="font-size:12px;">开启「经由 WARP」后，流量路径为：客户端 → VPS 入站 → 当前最优 WARP 槽位 → 海外代理 → 互联网。</div>
        </div>
        <div class="flex gap-2">
          <button class="btn btn-primary" @click="openNewOutbound">+ 新增出站节点</button>
          <button class="btn" @click="obImportModal=true">导入链接 / 订阅</button>
          <button class="btn" @click="grpForm={id:0,name:'自动优选组',tag:'',type:'urltest',member_tags:[],default_tag:''};grpModal=true">+ 新建策略组</button>
        </div>
      </div>

      <div class="card table-wrap">
        <table>
          <thead><tr><th>名称</th><th>协议</th><th>经由 WARP</th><th>实测 RTT</th><th>落地出口 / 结果</th><th>状态</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="ob in outbounds" :key="ob.id">
              <td>
                <strong>{{ ob.name }}</strong>
                <div class="muted mono" style="font-size:11px;">{{ ob.tag }}</div>
              </td>
              <td><span class="badge badge-blue">{{ ob.protocol }}</span></td>
              <td><span class="badge" :class="ob.detour_warp?'badge-green':'badge-muted'">{{ ob.detour_warp ? 'detour→WARP' : '直连' }}</span></td>
              <td>{{ ob.last_rtt_ms ? Math.round(ob.last_rtt_ms)+' ms' : '-' }}</td>
              <td class="mono">
                <span v-if="ob.last_exit_ip">{{ ob.last_exit_ip }} ({{ ob.last_exit_country }})</span>
                <span v-else-if="ob.last_error" class="ellipsis muted" :title="ob.last_error" style="color:#fca5a5;">{{ ob.last_error }}</span>
                <span v-else class="muted">-</span>
              </td>
              <td><span class="badge" :class="ob.enabled?'badge-green':'badge-muted'">{{ ob.enabled ? '启用' : '停用' }}</span></td>
              <td>
                <div class="flex gap-2">
                  <button class="btn btn-sm btn-primary" @click="testOutbound(ob)">穿透WARP实测</button>
                  <button v-if="ob.tag!=='warp-direct'" class="btn btn-sm" @click="editOutbound(ob)">编辑</button>
                  <button v-if="ob.tag!=='warp-direct'" class="btn btn-sm btn-danger" @click="deleteOutbound(ob.id)">删除</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="card" v-if="groups.length">
        <strong style="display:block;margin-bottom:10px;">出站策略组</strong>
        <div class="table-wrap">
          <table>
            <thead><tr><th>名称</th><th>Tag</th><th>模式</th><th>成员</th><th>操作</th></tr></thead>
            <tbody>
              <tr v-for="g in groups" :key="g.id">
                <td>{{ g.name }}</td>
                <td class="mono">{{ g.tag }}</td>
                <td><span class="badge badge-purple">{{ g.type }}</span></td>
                <td class="mono"><span class="ellipsis" :title="g.member_tags_json">{{ g.member_tags_json }}</span></td>
                <td><button class="btn btn-sm btn-danger" @click="api(`/api/outbound-groups/${g.id}`,{method:'DELETE'}).then(loadAll)">删除</button></td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- TAB 4: INBOUNDS -->
    <div v-if="tab==='inbounds'" class="grid" style="gap:16px;">
      <div class="card flex between wrap gap-2">
        <div>
          <strong>入站节点管理（多协议并存 · 支持按入站绑定独立链式出口）</strong>
          <div class="muted flex wrap gap-2" style="font-size:12px;margin-top:4px;">
            <span class="mono break-all">{{ pageOrigin }}/api/sub/{{ status?.sub_token }}</span>
            <button class="btn btn-sm" @click="copyText(`${pageOrigin}/api/sub/${status?.sub_token}`)">复制 URI 订阅</button>
            <button class="btn btn-sm" @click="copyText(`${pageOrigin}/api/sub/${status?.sub_token}?format=clash`)">复制 Clash 订阅</button>
          </div>
        </div>
        <button class="btn btn-primary" @click="openNewInbound">+ 新建入站节点</button>
      </div>

      <div class="card table-wrap">
        <table>
          <thead><tr><th>名称</th><th>协议</th><th>监听端口</th><th>外部地址(NAT)</th><th>绑定出口</th><th>状态</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="inb in inbounds" :key="inb.id">
              <td><strong>{{ inb.name }}</strong></td>
              <td><span class="badge badge-purple">{{ inb.protocol }}</span></td>
              <td class="mono">{{ inb.listen }}:{{ inb.port }}</td>
              <td class="mono muted">{{ inb.external_host ? `${inb.external_host}:${inb.external_port || inb.port}` : '自动' }}</td>
              <td class="mono"><span class="badge badge-blue">{{ inb.target_outbound_tag }}</span></td>
              <td><span class="badge" :class="inb.enabled?'badge-green':'badge-muted'">{{ inb.enabled ? '运行' : '停用' }}</span></td>
              <td>
                <div class="flex gap-2">
                  <button class="btn btn-sm btn-green" @click="openShare(inb)">二维码/链接</button>
                  <button class="btn btn-sm" @click="editInbound(inb)">编辑</button>
                  <button class="btn btn-sm btn-danger" @click="deleteInbound(inb.id)">删除</button>
                </div>
              </td>
            </tr>
            <tr v-if="!inbounds.length"><td colspan="7" class="muted">暂无入站节点，点击右上角「新建入站节点」创建 VMess / VLESS / Trojan / Hysteria2 等入口。</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- TAB 5: SYSTEM SETTINGS & LIVE LOGS -->
    <div v-if="tab==='settings' && sysConfig" class="grid grid-2">
      <div class="card">
        <strong style="display:block;margin-bottom:12px;">系统基础配置与安全（WARP 优选参数已归口至「优选与节点管理 → 优选策略」）</strong>
        <div class="form-row"><label>GitHub 加速镜像前缀 (国内 VPS 冷启动)</label><input class="input" v-model="sysConfig.network.github_mirror" placeholder="例如 https://ghfast.top/" /></div>
        <div class="form-row"><label>外部访问域名/IP (NAT VPS 端口映射填此项)</label><input class="input" v-model="sysConfig.network.external_host" /></div>
        <div class="form-row"><label>引导阶段 HTTP/SOCKS 代理 (可选)</label><input class="input mono" v-model="sysConfig.network.bootstrap_proxy" placeholder="http://127.0.0.1:7890" /></div>
        <div class="flex gap-2 wrap">
          <button class="btn btn-primary" @click="saveSysConfig">保存设置</button>
          <button class="btn" @click="checkUpdate">检查版本更新</button>
          <a class="btn" :href="`/api/system/backup?token=${encodeURIComponent(token)}`" style="text-decoration:none;">导出备份</a>
        </div>
        <div v-if="updateInfo" class="muted" style="margin-top:10px;font-size:13px;">
          当前版本: {{ updateInfo.current_version }} · 最新版本: {{ updateInfo.latest_version }}
          <span v-if="updateInfo.has_update" class="badge badge-amber">有新版本可用 (可用 warpctl update 升级)</span>
          <span v-else class="badge badge-green">已是最新</span>
        </div>

        <hr style="border-color:var(--border);margin:18px 0;" />
        <strong style="display:block;margin-bottom:10px;">安全密码修改</strong>
        <div class="form-row"><label>原 Web 密码</label><input class="input" type="password" v-model="passForm.old_password" /></div>
        <div class="form-row"><label>新 Web 密码</label><input class="input" type="password" v-model="passForm.new_password" /></div>
        <div class="form-row"><label>新 CLI (warpctl) 密码 (留空不改)</label><input class="input" type="password" v-model="passForm.cli_password" /></div>
        <button class="btn" @click="changePasswords">更新密码</button>
      </div>

      <div class="card">
        <strong style="display:block;margin-bottom:10px;">实时系统日志 (WebSocket)</strong>
        <div class="mono" style="background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:10px;height:540px;overflow-y:auto;font-size:12px;">
          <div v-for="(l, idx) in logs" :key="idx" style="margin-bottom:3px;word-break:break-word;">
            <span class="muted">[{{ formatTime(l.timestamp) }}]</span>
            <span :style="{color: l.level==='error'?'#f87171':l.level==='warn'?'#fbbf24':'#38bdf8'}"> [{{ l.source }}] </span>
            <span>{{ l.message }}</span>
          </div>
        </div>
      </div>
    </div>

    <!-- MODALS -->
    <div v-if="epImportModal" class="modal-backdrop" @click.self="epImportModal=false">
      <div class="modal">
        <h3>导入 WARP Endpoint / CIDR (MASQUE / WireGuard)</h3>
        <textarea class="input mono" rows="8" v-model="epImportPayload" placeholder="每行一个 IP、IP:Port 或 CIDR，例如：&#10;162.159.192.0/24&#10;162.159.198.1:8443"></textarea>
        <div class="flex gap-2" style="margin-top:12px;justify-content:flex-end;">
          <button class="btn" @click="epImportModal=false">取消</button>
          <button class="btn btn-primary" @click="submitEpImport">导入</button>
        </div>
      </div>
    </div>

    <div v-if="srcModal" class="modal-backdrop" @click.self="srcModal=false">
      <div class="modal">
        <h3>候选池源管理</h3>
        <div class="table-wrap" style="margin-bottom:14px;">
          <table>
            <thead><tr><th>名称</th><th>类型</th><th>上次同步</th><th>数量</th><th>操作</th></tr></thead>
            <tbody>
              <tr v-for="s in sources" :key="s.id">
                <td>{{ s.name }}</td><td>{{ s.type }}</td><td>{{ formatTime(s.last_sync_at) }}</td><td>{{ s.last_count }}</td>
                <td><button class="btn btn-sm btn-danger" @click="deleteSource(s.id)">删除</button></td>
              </tr>
            </tbody>
          </table>
        </div>
        <div class="form-row"><label>名称</label><input class="input" v-model="newSource.name" /></div>
        <div class="form-row"><label>类型</label>
          <select class="input" v-model="newSource.type"><option value="github_url">GitHub / HTTP URL</option><option value="preset_domains">预设域名列表 (AAAA)</option><option value="custom">自定义文本/CIDR</option></select>
        </div>
        <div class="form-row"><label>URL 或 CIDR 内容</label><textarea class="input" rows="3" v-model="newSource.url_or_content"></textarea></div>
        <div class="flex gap-2" style="justify-content:flex-end;">
          <button class="btn" @click="srcModal=false">关闭</button>
          <button class="btn btn-primary" @click="createSource">添加源</button>
        </div>
      </div>
    </div>

    <div v-if="histModal" class="modal-backdrop" @click.self="histModal=false">
      <div class="modal">
        <h3>历史性能记录 - {{ histTitle }}</h3>
        <div class="table-wrap" style="max-height:360px;overflow-y:auto;">
          <table>
            <thead><tr><th>时间</th><th>RTT (ms)</th><th>丢包</th><th>带宽 (Mbps)</th><th>评分</th></tr></thead>
            <tbody>
              <tr v-for="h in histItems" :key="h.id">
                <td>{{ formatTime(h.recorded_at) }}</td><td>{{ h.rtt_ms }}</td><td>{{ h.loss_pct }}%</td><td>{{ h.speed_mbps }}</td><td>{{ h.score }}</td>
              </tr>
              <tr v-if="!histItems.length"><td colspan="5" class="muted">暂无历史记录</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <div v-if="obModal" class="modal-backdrop" @click.self="obModal=false">
      <div class="modal">
        <h3>{{ obForm.id ? '编辑链式代理出口' : '新增链式代理出口' }}</h3>
        <div class="form-grid-2">
          <div class="form-row"><label>节点名称</label><input class="input" v-model="obForm.name" /></div>
          <div class="form-row"><label>协议</label>
            <select class="input" v-model="obForm.protocol">
              <option value="vmess">VMess</option><option value="vless">VLESS</option><option value="trojan">Trojan</option>
              <option value="shadowsocks">Shadowsocks</option><option value="socks">SOCKS5</option><option value="http">HTTP/HTTPS</option>
              <option value="hysteria2">Hysteria2 (UDP)</option><option value="tuic">TUIC (UDP)</option><option value="wireguard">WireGuard (UDP)</option>
            </select>
          </div>
          <div class="form-row"><label>服务器地址</label><input class="input" v-model="obForm.server" /></div>
          <div class="form-row"><label>端口</label><input class="input" type="number" v-model.number="obForm.server_port" /></div>
        </div>
        <div v-if="['vmess','vless','tuic'].includes(obForm.protocol)" class="form-row"><label>UUID</label><input class="input mono" v-model="obForm.uuid" /></div>
        <div v-if="['trojan','shadowsocks','hysteria2','tuic','socks','http'].includes(obForm.protocol)" class="form-row"><label>密码</label><input class="input" v-model="obForm.password" /></div>
        <div v-if="obForm.protocol==='shadowsocks'" class="form-row"><label>加密方式</label><input class="input" v-model="obForm.method" /></div>
        <div v-if="['socks','http'].includes(obForm.protocol)" class="form-row"><label>用户名 (可选)</label><input class="input" v-model="obForm.username" /></div>
        <div v-if="obForm.protocol==='wireguard'" class="form-grid-2">
          <div class="form-row"><label>本地内网地址</label><input class="input mono" v-model="obForm.wg_address" /></div>
          <div class="form-row"><label>Private Key</label><input class="input mono" v-model="obForm.wg_priv" /></div>
          <div class="form-row"><label>Peer Public Key</label><input class="input mono" v-model="obForm.wg_pub" /></div>
        </div>
        <div v-if="obForm.protocol!=='wireguard'" class="form-grid-2">
          <div class="form-row"><label>传输层</label><select class="input" v-model="obForm.transport_type"><option value="tcp">TCP</option><option value="ws">WebSocket</option><option value="grpc">gRPC</option></select></div>
          <div class="form-row"><label>WS Path / gRPC Service</label><input class="input" v-model="obForm.ws_path" /></div>
          <div class="form-row"><label>SNI</label><input class="input" v-model="obForm.sni" /></div>
          <div class="form-row"><label>TLS / 跳过证书校验</label>
            <div class="flex gap-3" style="padding-top:8px;">
              <label><input type="checkbox" v-model="obForm.tls_enabled" /> 启用 TLS</label>
              <label><input type="checkbox" v-model="obForm.insecure" /> Insecure</label>
            </div>
          </div>
        </div>
        <div class="flex gap-3" style="margin:10px 0;">
          <label><input type="checkbox" v-model="obForm.detour_warp" /> 经由 WARP 隧道链式转发 (detour)</label>
          <label><input type="checkbox" v-model="obForm.enabled" /> 启用节点</label>
        </div>
        <div class="flex gap-2" style="justify-content:flex-end;">
          <button class="btn" @click="obModal=false">取消</button>
          <button class="btn btn-primary" @click="saveOutbound">保存并应用</button>
        </div>
      </div>
    </div>

    <div v-if="obImportModal" class="modal-backdrop" @click.self="obImportModal=false">
      <div class="modal">
        <h3>批量导入链式代理节点 / 订阅</h3>
        <div class="form-row"><label>远程订阅地址 (自动经由 WARP 拉取)</label><input class="input" v-model="obImportSubURL" placeholder="https://..." /></div>
        <div class="form-row"><label>或粘贴分享链接 (vmess:// vless:// trojan:// ss:// socks5:// hysteria2:// tuic://)</label>
          <textarea class="input mono" rows="6" v-model="obImportText"></textarea>
        </div>
        <label><input type="checkbox" v-model="obImportDetour" /> 默认开启经由 WARP 链式转发</label>
        <div class="flex gap-2" style="margin-top:14px;justify-content:flex-end;">
          <button class="btn" @click="obImportModal=false">取消</button>
          <button class="btn btn-primary" @click="importOutbounds">开始导入</button>
        </div>
      </div>
    </div>

    <div v-if="grpModal" class="modal-backdrop" @click.self="grpModal=false">
      <div class="modal">
        <h3>新建出站策略组</h3>
        <div class="form-row"><label>策略组名称</label><input class="input" v-model="grpForm.name" /></div>
        <div class="form-row"><label>模式</label>
          <select class="input" v-model="grpForm.type"><option value="urltest">自动最低延迟 (urltest)</option><option value="selector">手动选择 (selector)</option></select>
        </div>
        <div class="form-row"><label>成员节点</label>
          <div class="flex wrap gap-2">
            <label v-for="ob in outbounds" :key="ob.tag" class="badge badge-muted" style="cursor:pointer;">
              <input type="checkbox" :value="ob.tag" v-model="grpForm.member_tags" /> {{ ob.name }}
            </label>
          </div>
        </div>
        <div class="flex gap-2" style="justify-content:flex-end;">
          <button class="btn" @click="grpModal=false">取消</button>
          <button class="btn btn-primary" @click="saveGroup">保存</button>
        </div>
      </div>
    </div>

    <div v-if="inModal" class="modal-backdrop" @click.self="inModal=false">
      <div class="modal">
        <h3>{{ inForm.id ? '编辑入站节点' : '新建入站节点' }}</h3>
        <div class="form-grid-2">
          <div class="form-row"><label>节点名称</label><input class="input" v-model="inForm.name" /></div>
          <div class="form-row"><label>入站协议</label>
            <select class="input" v-model="inForm.protocol">
              <option value="vmess">VMess</option><option value="vless">VLESS (TLS/Reality)</option><option value="trojan">Trojan</option>
              <option value="shadowsocks">Shadowsocks</option><option value="hysteria2">Hysteria2 (UDP)</option>
              <option value="tuic">TUIC (UDP)</option><option value="mixed">Mixed (HTTP+SOCKS5)</option>
            </select>
          </div>
          <div class="form-row"><label>监听端口</label><input class="input" type="number" v-model.number="inForm.port" /></div>
          <div class="form-row"><label>绑定出口 (路由目标)</label>
            <select class="input" v-model="inForm.target_outbound_tag">
              <option value="warp-transport">warp-transport (WARP 直出)</option>
              <option v-for="ob in outbounds" :key="ob.tag" :value="ob.tag">{{ ob.name }} ({{ ob.tag }})</option>
              <option v-for="g in groups" :key="g.tag" :value="g.tag">[组] {{ g.name }} ({{ g.tag }})</option>
            </select>
          </div>
          <div class="form-row"><label>外部连接地址 (NAT VPS 可填)</label><input class="input" v-model="inForm.external_host" placeholder="留空自动使用公网IP" /></div>
          <div class="form-row"><label>外部映射端口 (NAT VPS 可填)</label><input class="input" type="number" v-model.number="inForm.external_port" /></div>
        </div>
        <div v-if="['vmess','vless','tuic'].includes(inForm.protocol)" class="form-row">
          <label>UUID</label>
          <div class="flex gap-2">
            <input class="input mono" v-model="inForm.uuid" />
            <button class="btn" @click="api('/api/tools/gen-uuid',{method:'POST'}).then((r:any)=>inForm.uuid=r.uuid)">随机</button>
          </div>
        </div>
        <div v-if="['trojan','shadowsocks','hysteria2','tuic','mixed'].includes(inForm.protocol)" class="form-row">
          <label>密码</label><input class="input" v-model="inForm.password" />
        </div>
        <div v-if="inForm.protocol==='shadowsocks'" class="form-row"><label>加密方式</label><input class="input" v-model="inForm.method" /></div>
        <div class="form-grid-2">
          <div class="form-row"><label>传输层</label><select class="input" v-model="inForm.transport_type"><option value="tcp">TCP</option><option value="ws">WebSocket</option><option value="grpc">gRPC</option></select></div>
          <div class="form-row"><label>WS Path</label><input class="input" v-model="inForm.ws_path" /></div>
          <div class="form-row"><label>TLS SNI (自签证书自动生成)</label><input class="input" v-model="inForm.sni" /></div>
          <div class="form-row" style="padding-top:22px;">
            <label><input type="checkbox" v-model="inForm.tls_enabled" /> 启用 TLS</label>
            <button v-if="inForm.protocol==='vless'" class="btn btn-sm" style="margin-left:10px;" @click="genRealityForInbound">生成 Reality 密钥</button>
          </div>
        </div>
        <div v-if="inForm.reality_enabled" class="muted mono" style="font-size:12px;margin-bottom:8px;">
          Reality 公钥: {{ inForm.reality_pub }} · ShortID: {{ inForm.reality_sid }}
        </div>
        <div class="flex gap-2" style="justify-content:flex-end;">
          <button class="btn" @click="inModal=false">取消</button>
          <button class="btn btn-primary" @click="saveInbound">保存并应用</button>
        </div>
      </div>
    </div>

    <div v-if="shareModal" class="modal-backdrop" @click.self="shareModal=false">
      <div class="modal" style="max-width:460px;text-align:center;">
        <h3>{{ shareTitle }}</h3>
        <img v-if="shareQR" :src="shareQR" style="border-radius:10px;margin:10px auto;display:block;" />
        <textarea class="input mono" rows="4" readonly :value="shareURI"></textarea>
        <div class="flex gap-2" style="margin-top:12px;justify-content:center;">
          <button class="btn btn-primary" @click="copyText(shareURI)">复制链接</button>
          <button class="btn" @click="shareModal=false">关闭</button>
        </div>
      </div>
    </div>

    <div v-if="toastMsg" class="toast">{{ toastMsg }}</div>
  </div>
</template>
