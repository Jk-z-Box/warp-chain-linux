<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue'
import { api, getToken, setToken, formatBytes, formatTime } from './api'
import QRCode from 'qrcode'

const token = ref(getToken())
const pageOrigin = window.location.origin
const loginUser = ref('admin')
const loginPass = ref('')
const loginErr = ref('')

const tab = ref<'dashboard' | 'endpoints' | 'strategy' | 'outbounds' | 'inbounds' | 'settings'>('dashboard')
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
const epStatusFilter = ref('all')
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
      api(`/api/endpoints?status=${epStatusFilter.value}&transport=${epTransFilter.value}`),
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
  endpoints.value = await api(`/api/endpoints?status=${epStatusFilter.value}&transport=${epTransFilter.value}`)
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
  if (epStatusFilter.value !== 'all' && ep.status !== epStatusFilter.value) return
  if (epTransFilter.value !== 'all' && ep.transport !== epTransFilter.value) return
  const idx = endpoints.value.findIndex((x: any) => x.id === ep.id || (x.ip === ep.ip && x.port === ep.port && x.transport === ep.transport))
  if (idx >= 0) {
    endpoints.value[idx] = ep
  } else {
    endpoints.value.unshift(ep)
  }
  endpoints.value.sort((a: any, b: any) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0) || (b.score || 0) - (a.score || 0) || (a.tun_rtt_ms || 9999) - (b.tun_rtt_ms || 9999))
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
    notify('正在通过当前 WARP 隧道实测下载带宽...')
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
    notify('WARP 注册成功，正在启动隧道')
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function registerWG() {
  try {
    notify('正在生成 / 同步 WireGuard UDP 凭据...')
    const res = await api<any>('/api/warp/wg-register', { method: 'POST' })
    notify(`WARP WireGuard 凭据已就绪 (${res.ipv4 || res.source || 'wg'})`)
    await loadAll()
  } catch (e: any) { notify(e.message) }
}

async function startScan(withSpeed: boolean) {
  try {
    await api('/api/scanner/start', { method: 'POST', body: JSON.stringify({ with_speed: withSpeed }) })
    notify(withSpeed ? '已启动含带宽测速的深度优选' : '已启动快速 MASQUE Endpoint 扫描')
  } catch (e: any) { notify(e.message) }
}

async function stopScan() {
  await api('/api/scanner/stop', { method: 'POST' })
  notify('已停止扫描')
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
    await reloadEndpoints()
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
    cfg.transport = { type: 'ws', path: f.ws_path || '/ws' }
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
    notify('全部优选与健康策略已保存并生效')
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
</script>

<template>
  <!-- Login Screen -->
  <div v-if="!token" style="min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;">
    <div class="card" style="width:100%;max-width:380px;padding:28px;">
      <h2 style="margin:0 0 6px;">WARP Chain 控制台</h2>
      <p class="muted" style="margin:0 0 18px;font-size:13px;">WARP MASQUE 优选 · 多协议链式代理枢纽</p>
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
      <div class="flex gap-3 wrap">
        <div>
          <h2 style="margin:0;font-size:20px;">WARP Chain Panel</h2>
          <div class="muted" style="font-size:12px;">
            {{ status?.runtime?.version }} · {{ status?.external_host }} ·
            <span v-if="status?.runtime?.singbox?.running" style="color:#4ade80;">sing-box 运行中</span>
            <span v-else style="color:#f87171;">sing-box 未运行</span> ·
            <span v-if="wsConnected" style="color:#38bdf8;">● WS 实时监控中 (1s)</span>
            <span v-else style="color:#fbbf24;">○ WS 重连中...</span>
          </div>
        </div>
      </div>
      <div class="flex gap-2 wrap">
        <button class="btn" :class="{ 'btn-primary': tab==='dashboard' }" @click="tab='dashboard'">运行总览</button>
        <button class="btn" :class="{ 'btn-primary': tab==='endpoints' }" @click="tab='endpoints';reloadEndpoints()">WARP 候选池</button>
        <button class="btn" :class="{ 'btn-primary': tab==='strategy' }" @click="tab='strategy'">优选与健康策略</button>
        <button class="btn" :class="{ 'btn-primary': tab==='outbounds' }" @click="tab='outbounds'">链式代理出口</button>
        <button class="btn" :class="{ 'btn-primary': tab==='inbounds' }" @click="tab='inbounds'">入站节点管理</button>
        <button class="btn" :class="{ 'btn-primary': tab==='settings' }" @click="tab='settings'">系统与日志</button>
        <button class="btn btn-danger" @click="logout">退出</button>
      </div>
    </header>

    <!-- TAB 1: DASHBOARD -->
    <div v-if="tab==='dashboard'" class="grid" style="gap:16px;">
      <!-- WARP Registration Banner if missing -->
      <div v-if="status && (!status.runtime.warp_registered || !status.runtime.wg_registered)" class="card" style="border-color:var(--amber);">
        <div class="flex between wrap gap-3">
          <div>
            <strong>{{ !status.runtime.warp_registered ? '尚未注册 Cloudflare WARP 设备' : 'MASQUE 已注册，可选同步 WireGuard UDP 凭据' }}</strong>
            <div class="muted" style="font-size:13px;">注册一次即可同时支持 MASQUE (H3/H2) 与 WireGuard UDP 多槽位统一优选（可选填写 ZeroTrust Team JWT 或 WARP+ License）。</div>
          </div>
          <div class="flex gap-2 wrap">
            <template v-if="!status.runtime.warp_registered">
              <input class="input" style="width:180px;" v-model="warpLicense" placeholder="可选 License Key" />
              <input class="input" style="width:180px;" v-model="warpTeamJWT" placeholder="可选 Team JWT" />
              <button class="btn btn-primary" @click="registerWARP">一键注册 MASQUE</button>
            </template>
            <button v-if="!status.runtime.wg_registered" class="btn" @click="registerWG">注册/同步 WG 凭据</button>
          </div>
        </div>
      </div>

      <!-- KPI Cards -->
      <div class="grid grid-4">
        <div class="card">
          <div class="flex between">
            <span class="muted" style="font-size:12px;">当前主用 Endpoint</span>
            <span class="badge badge-blue">{{ status?.runtime?.active_endpoint?.transport?.toUpperCase() || '-' }}</span>
          </div>
          <div class="mono" style="font-size:16px;font-weight:700;margin:6px 0;">
            {{ status?.runtime?.active_endpoint ? `${status.runtime.active_endpoint.ip}:${status.runtime.active_endpoint.port}` : '未连接' }}
          </div>
          <div class="flex gap-2">
            <span class="badge badge-green" v-if="status?.runtime?.colo">Colo: {{ status.runtime.colo }}</span>
            <span class="badge badge-muted" v-if="status?.runtime?.active_endpoint?.score">评分 {{ status.runtime.active_endpoint.score.toFixed(1) }}</span>
          </div>
        </div>
        <div class="card">
          <div class="flex between">
            <span class="muted" style="font-size:12px;">隧道 1-RTT / 实测带宽</span>
            <button class="btn btn-sm" @click="measureActiveSpeed">实测带宽</button>
          </div>
          <div style="font-size:18px;font-weight:700;margin:6px 0;">
            {{ status?.runtime?.active_endpoint?.tun_rtt_ms ? `${status.runtime.active_endpoint.tun_rtt_ms.toFixed(1)} ms` : (status?.runtime?.active_endpoint?.rtt_ms ? `${status.runtime.active_endpoint.rtt_ms.toFixed(1)} ms` : '-') }}
            <span style="color:#4ade80;font-size:14px;"> · {{ status?.runtime?.active_endpoint?.speed_mbps ? status.runtime.active_endpoint.speed_mbps.toFixed(1)+' Mbps' : '待测' }}</span>
          </div>
          <div class="muted" style="font-size:12px;">初筛 RTT: {{ status?.runtime?.active_endpoint?.rtt_ms ? status.runtime.active_endpoint.rtt_ms.toFixed(1)+'ms' : '-' }} · 丢包 {{ status?.runtime?.active_endpoint?.loss_pct ?? 0 }}%</div>
        </div>
        <div class="card">
          <div class="muted" style="font-size:12px;">WARP 落地出口 & 节点池</div>
          <div class="mono" style="font-size:16px;font-weight:700;margin:6px 0;">{{ status?.runtime?.exit_ip || '探测中...' }}</div>
          <div class="muted" style="font-size:12px;">
            {{ status?.runtime?.exit_country || '-' }} ·
            健康池 {{ status?.runtime?.pool?.healthy_pool_count ?? 0 }}/{{ status?.runtime?.pool?.pool_target_size ?? 10 }} ·
            豁免 {{ status?.runtime?.pool?.exempt_pool_count ?? 0 }} ·
            冷却 {{ status?.runtime?.pool?.cooldown_pool_count ?? 0 }}
          </div>
        </div>
        <div class="card">
          <div class="muted" style="font-size:12px;">实时速率 & 累计流量</div>
          <div style="font-size:16px;font-weight:700;margin:6px 0;">
            ↑ {{ formatRate(traffic.up_bps) }} / ↓ {{ formatRate(traffic.down_bps) }}
          </div>
          <div class="muted" style="font-size:12px;">累计 ↑ {{ formatBytes(connections.uploadTotal) }} / ↓ {{ formatBytes(connections.downloadTotal) }} · 连接 {{ connections.connections?.length || 0 }}</div>
        </div>
      </div>

      <!-- Real-time Sparklines -->
      <div class="grid grid-2">
        <div class="card flex between gap-3">
          <div>
            <div class="muted" style="font-size:12px;">隧道实时延迟趋势 (近 60s)</div>
            <div style="font-size:20px;font-weight:700;color:#38bdf8;">
              {{ rttHistory.length ? rttHistory[rttHistory.length - 1].toFixed(1) + ' ms' : '-' }}
            </div>
          </div>
          <svg width="220" height="44" style="overflow:visible;">
            <polyline v-if="rttHistory.length > 1" fill="none" stroke="#38bdf8" stroke-width="2" :points="sparklinePoints(rttHistory)" />
          </svg>
        </div>
        <div class="card flex between gap-3">
          <div>
            <div class="muted" style="font-size:12px;">实时下行吞吐趋势 (近 60s)</div>
            <div style="font-size:20px;font-weight:700;color:#4ade80;">
              {{ formatRate(traffic.down_bps) }}
            </div>
          </div>
          <svg width="220" height="44" style="overflow:visible;">
            <polyline v-if="speedHistory.length > 1" fill="none" stroke="#4ade80" stroke-width="2" :points="sparklinePoints(speedHistory)" />
          </svg>
        </div>
      </div>

      <!-- Pipeline & Quick Controls -->
      <div class="grid grid-2">
        <div class="card">
          <div class="flex between" style="margin-bottom:12px;">
            <strong>多槽位 WARP 隧道状态 (MASQUE / WG Blue-Green 热备)</strong>
            <div class="flex gap-2">
              <button class="btn btn-sm btn-primary" :disabled="status?.runtime?.scan?.running" @click="startScan(false)">快速优选</button>
              <button class="btn btn-sm" :disabled="status?.runtime?.scan?.running" @click="startScan(true)">深度测速优选</button>
              <button class="btn btn-sm btn-danger" v-if="status?.runtime?.scan?.running" @click="stopScan">停止</button>
            </div>
          </div>
          <div v-if="status?.runtime?.scan?.running" style="margin-bottom:10px;padding:8px 10px;border-radius:8px;background:var(--amber-bg);border:1px solid rgba(245,158,11,.35);">
            <div class="flex between" style="font-size:12px;color:#fbbf24;margin-bottom:4px;">
              <span>正在优选: <strong>{{ status.runtime.scan.phase }}</strong> {{ status.runtime.scan.current_target }}</span>
              <span>进度 {{ status.runtime.scan.done }}/{{ status.runtime.scan.total || '?' }} · 可用 {{ status.runtime.scan.discovered }}</span>
            </div>
            <div style="height:5px;border-radius:999px;background:rgba(255,255,255,.1);overflow:hidden;">
              <div :style="{width: status.runtime.scan.total ? Math.min(100, (status.runtime.scan.done/status.runtime.scan.total)*100)+'%' : '35%', height:'100%', background:'#fbbf24', transition:'width .3s'}"></div>
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>槽位</th><th>角色</th><th>本地端口</th><th>状态</th><th>目标 Endpoint</th><th>协议 / 引擎</th></tr></thead>
              <tbody>
                <tr v-for="sl in status?.runtime?.slots || []" :key="sl.index">
                  <td class="mono">{{ sl.tag }}</td>
                  <td><span class="badge" :class="sl.role==='primary'?'badge-green':sl.role==='standby'?'badge-blue':'badge-muted'">{{ sl.role }}</span></td>
                  <td class="mono">127.0.0.1:{{ sl.port }}</td>
                  <td><span class="badge" :class="slotBadge(sl.state)">{{ sl.state }}</span></td>
                  <td class="mono">{{ sl.endpoint ? `${sl.endpoint.ip}:${sl.endpoint.port}` : '-' }}</td>
                  <td>{{ sl.endpoint?.transport?.toUpperCase() || '-' }}<span v-if="sl.engine" class="muted" style="font-size:11px;"> · {{ sl.engine }}</span></td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="flex between" style="margin-bottom:12px;">
            <strong>近期自动切换记录</strong>
            <button class="btn btn-sm" @click="api('/api/service/reload',{method:'POST'}).then(()=>notify('sing-box 已重载'))">重载 sing-box</button>
          </div>
          <div class="table-wrap" style="max-height:220px;overflow-y:auto;">
            <table>
              <thead><tr><th>时间</th><th>从</th><th>切换至</th><th>原因</th></tr></thead>
              <tbody>
                <tr v-for="ev in switchEvents.slice(0, 15)" :key="ev.id">
                  <td class="muted">{{ formatTime(ev.created_at) }}</td>
                  <td class="mono">{{ ev.from_endpoint || '-' }}</td>
                  <td class="mono">{{ ev.to_endpoint }}</td>
                  <td>{{ ev.reason }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <!-- Active Connections -->
      <div class="card">
        <strong style="display:block;margin-bottom:10px;">实时活跃连接 (sing-box Clash API)</strong>
        <div class="table-wrap" style="max-height:260px;overflow-y:auto;">
          <table>
            <thead><tr><th>入站</th><th>目标地址</th><th>网络</th><th>链路</th><th>上传/下载</th><th>操作</th></tr></thead>
            <tbody>
              <tr v-for="c in (connections.connections || []).slice(0, 30)" :key="c.id">
                <td class="mono">{{ c.metadata?.inboundTag || '-' }}</td>
                <td class="mono">{{ c.metadata?.host || c.metadata?.destinationIP }}:{{ c.metadata?.destinationPort }}</td>
                <td>{{ c.metadata?.network }}</td>
                <td class="mono">{{ (c.chains || []).join(' → ') }}</td>
                <td>{{ formatBytes(c.upload) }} / {{ formatBytes(c.download) }}</td>
                <td><button class="btn btn-sm btn-danger" @click="api(`/api/connections/${c.id}`,{method:'DELETE'})">断开</button></td>
              </tr>
              <tr v-if="!connections.connections?.length"><td colspan="6" class="muted">暂无活跃连接</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- TAB 2: ENDPOINTS -->
    <div v-if="tab==='endpoints'" class="grid" style="gap:16px;">
      <div class="card flex between wrap gap-3">
        <div class="flex gap-2 wrap">
          <select class="input" style="width:150px;" v-model="epStatusFilter" @change="reloadEndpoints">
            <option value="all">全部状态</option>
            <option value="in_pool">目标健康池 (InPool)</option>
            <option value="exempt">豁免直通池 (Exempt)</option>
            <option value="active">主用 (Active)</option>
            <option value="standby">热备 (Standby)</option>
            <option value="candidate">候选 (Candidate)</option>
            <option value="cooldown">冷却 (Cooldown)</option>
            <option value="banned">拉黑 (Banned)</option>
          </select>
          <select class="input" style="width:150px;" v-model="epTransFilter" @change="reloadEndpoints">
            <option value="all">全部协议</option>
            <option value="wg">WG (WireGuard UDP)</option>
            <option value="h3">H3 (QUIC)</option>
            <option value="h2">H2 (TCP)</option>
          </select>
          <button class="btn btn-primary" :disabled="status?.runtime?.scan?.running" @click="startScan(false)">快速扫描</button>
          <button class="btn" :disabled="status?.runtime?.scan?.running" @click="startScan(true)">含带宽扫描</button>
          <button class="btn" :disabled="status?.runtime?.pool?.post_speed_running" @click="triggerPostSpeedTest">入池后复测</button>
          <button class="btn" @click="findSNI">Find-SNI</button>
        </div>
        <div class="flex gap-2 wrap">
          <span class="badge badge-green">健康池 {{ status?.runtime?.pool?.healthy_pool_count ?? 0 }}/{{ status?.runtime?.pool?.pool_target_size ?? 10 }}</span>
          <span class="badge badge-blue">豁免 {{ status?.runtime?.pool?.exempt_pool_count ?? 0 }}</span>
          <span class="badge badge-amber">冷却 {{ status?.runtime?.pool?.cooldown_pool_count ?? 0 }}</span>
          <span class="badge badge-muted">共 {{ endpoints.length }} 条</span>
          <button class="btn" @click="syncSources">同步 GitHub 池</button>
          <button class="btn" @click="epImportModal=true">导入 IP/CIDR</button>
          <button class="btn" @click="srcModal=true">管理源 ({{ sources.length }})</button>
        </div>
      </div>

      <div v-if="status?.runtime?.pool?.post_speed_running" class="card" style="border-color:var(--blue);">
        <div class="flex between" style="font-size:13px;color:#38bdf8;">
          <span>入池后逐个带宽复测中: <strong class="mono">{{ status.runtime.pool.post_speed_target }}</strong></span>
          <span>进度 {{ status.runtime.pool.post_speed_done }}/{{ status.runtime.pool.post_speed_total }}</span>
        </div>
      </div>

      <div v-if="status?.runtime?.scan?.running" class="card" style="border-color:var(--amber);">
        <div class="flex between" style="font-size:13px;color:#fbbf24;margin-bottom:6px;">
          <span>实时优选进行中: <strong>{{ status.runtime.scan.phase }}</strong> {{ status.runtime.scan.current_target }}</span>
          <span>进度 {{ status.runtime.scan.done }}/{{ status.runtime.scan.total || '?' }} · 实时更新 {{ status.runtime.scan.discovered }} 条</span>
        </div>
        <div style="height:6px;border-radius:999px;background:rgba(255,255,255,.1);overflow:hidden;">
          <div :style="{width: status.runtime.scan.total ? Math.min(100, (status.runtime.scan.done/status.runtime.scan.total)*100)+'%' : '35%', height:'100%', background:'#fbbf24', transition:'width .3s'}"></div>
        </div>
      </div>

      <div class="card table-wrap">
        <table>
          <thead>
            <tr>
              <th>Endpoint</th><th>协议</th><th>SNI</th><th>Colo</th><th>基础 RTT(初筛)</th><th>隧道 RTT</th>
              <th>丢包</th><th>实测带宽</th><th>综合分</th><th>巡检级别</th><th>状态</th><th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="ep in endpoints" :key="ep.id">
              <td class="mono">
                <span v-if="ep.pinned" title="已固定">📌</span>
                {{ ep.ip }}:{{ ep.port }}
                <span v-if="ep.in_pool && ep.pool_role==='exempt'" class="badge badge-blue" style="margin-left:4px;">豁免池</span>
                <span v-else-if="ep.in_pool" class="badge badge-green" style="margin-left:4px;">健康池</span>
              </td>
              <td><span class="badge" :class="ep.transport==='wg'?'badge-green':ep.transport==='h3'?'badge-purple':'badge-blue'">{{ ep.transport.toUpperCase() }}</span></td>
              <td class="mono muted">{{ ep.sni || '-' }}</td>
              <td>{{ ep.colo || '-' }}</td>
              <td>{{ ep.rtt_ms ? ep.rtt_ms.toFixed(1)+' ms' : '-' }}</td>
              <td><strong>{{ ep.tun_rtt_ms ? ep.tun_rtt_ms.toFixed(1)+' ms' : '-' }}</strong></td>
              <td>{{ ep.loss_pct }}%</td>
              <td style="color:#4ade80;">{{ ep.speed_mbps ? ep.speed_mbps.toFixed(1)+' Mbps' : '-' }}</td>
              <td><strong>{{ ep.score ? ep.score.toFixed(1) : '-' }}</strong></td>
              <td><span class="badge badge-muted">{{ ep.check_tier }}</span></td>
              <td>
                <span class="badge" :class="ep.status==='active'?'badge-green':ep.status==='standby'?'badge-blue':ep.status==='banned'?'badge-red':ep.status==='cooldown'?'badge-amber':'badge-muted'">
                  {{ ep.status }}
                </span>
              </td>
              <td class="flex gap-2">
                <button class="btn btn-sm btn-green" @click="epAction(ep.id, 'activate')">启用</button>
                <button class="btn btn-sm" @click="epAction(ep.id, 'test')">测速</button>
                <button class="btn btn-sm" @click="epAction(ep.id, ep.pinned ? 'unpin' : 'pin')">{{ ep.pinned ? '解绑' : '固定' }}</button>
                <button class="btn btn-sm" @click="viewEpHistory(ep)">曲线</button>
                <button class="btn btn-sm btn-danger" @click="epAction(ep.id, ep.status==='banned' ? 'unban' : 'ban')">{{ ep.status==='banned' ? '解封' : '拉黑' }}</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- TAB 2.5: STRATEGY (cfnat-linux full optimizer customization) -->
    <div v-if="tab==='strategy' && sysConfig" class="grid" style="gap:16px;">
      <div class="card flex between wrap gap-3">
        <div>
          <strong>优选与健康策略中心（完整对齐 cfnat-linux 目标健康池架构）</strong>
          <div class="muted" style="font-size:12px;">
            当前目标池: 健康 {{ status?.runtime?.pool?.healthy_pool_count ?? 0 }}/{{ sysConfig.scanner.pool_size }} ·
            补齐下限 {{ sysConfig.scanner.min_healthy_count }} ·
            豁免直通 {{ status?.runtime?.pool?.exempt_pool_count ?? 0 }} ·
            冷却恢复 {{ status?.runtime?.pool?.cooldown_pool_count ?? 0 }}
          </div>
        </div>
        <div class="flex gap-2 wrap">
          <button class="btn btn-primary" @click="saveStrategyConfig">保存全部策略</button>
          <button class="btn" :disabled="status?.runtime?.scan?.running" @click="startScan(sysConfig.scanner.speed_test.enabled)">按当前策略优选</button>
          <button class="btn" :disabled="status?.runtime?.pool?.post_speed_running" @click="triggerPostSpeedTest">执行入池后复测</button>
        </div>
      </div>

      <div class="grid grid-2">
        <!-- Card 1: Target Pool & Colo -->
        <div class="card">
          <strong style="display:block;margin-bottom:10px;">1. 目标池规模与机房筛选</strong>
          <div class="flex gap-3 wrap" style="margin-bottom:10px;">
            <label><input type="checkbox" v-model="sysConfig.scanner.enabled" /> 启用自动优选</label>
            <label><input type="checkbox" v-model="sysConfig.scanner.random_ips" /> 随机采样候选池 (random_ips)</label>
          </div>
          <div class="grid grid-2">
            <div class="form-row"><label>最大候选采样上限 (max_candidates)</label><input class="input" type="number" v-model.number="sysConfig.scanner.max_candidates" /></div>
            <div class="form-row"><label>有效 IP 配额 (valid_ip_count)</label><input class="input" type="number" v-model.number="sysConfig.scanner.valid_ip_count" /></div>
            <div class="form-row"><label>目标健康池容量 (pool_size)</label><input class="input" type="number" v-model.number="sysConfig.scanner.pool_size" /></div>
            <div class="form-row"><label>健康节点下限/补齐阈值 (min_healthy_count)</label><input class="input" type="number" v-model.number="sysConfig.scanner.min_healthy_count" /></div>
          </div>
          <div class="form-row"><label>机房白名单 colos (IATA 逗号分隔，如 HKG, NRT, SIN, LAX；留空不限)</label><input class="input mono" v-model="colosText" placeholder="例如 LAX, SJC, NRT" /></div>
          <div class="form-row"><label>机房黑名单 exclude_colos (命中即排除)</label><input class="input mono" v-model="excludeColosText" placeholder="例如 FRA, AMS" /></div>
          <div class="form-row"><label>加分偏好机房 preferred_colos</label><input class="input mono" v-model="preferredColosText" placeholder="例如 HKG, NRT, LAX" /></div>
        </div>

        <!-- Card 2: Latency, Probe Modes & Concurrency -->
        <div class="card">
          <strong style="display:block;margin-bottom:10px;">2. 延迟门槛、分环节探测模式与并发控制</strong>
          <div class="grid grid-2">
            <div class="form-row"><label>最大允许延迟 ms (max_latency_ms)</label><input class="input" type="number" v-model.number="sysConfig.scanner.max_latency_ms" /></div>
            <div class="form-row"><label>单次建连超时 ms (dial_timeout_ms)</label><input class="input" type="number" v-model.number="sysConfig.scanner.dial_timeout_ms" /></div>
            <div class="form-row"><label>最大允许丢包率 % (max_loss_pct)</label><input class="input" type="number" step="0.5" v-model.number="sysConfig.scanner.max_loss_pct" /></div>
            <div class="form-row"><label>L1 初筛并发 / 限速 (PPS)</label>
              <div class="flex gap-2">
                <input class="input" type="number" v-model.number="sysConfig.scanner.concurrency" title="L1 Concurrency" />
                <input class="input" type="number" v-model.number="sysConfig.scanner.rate_limit_pps" title="PPS" />
              </div>
            </div>
            <div class="form-row"><label>重选探测模式 (scan_probe_mode)</label>
              <select class="input" v-model="sysConfig.scanner.scan_probe_mode">
                <option value="masque_tunnel">masque_tunnel (真实 MASQUE 隧道)</option>
                <option value="tls_mtls">tls_mtls (TLS H2 握手)</option>
                <option value="tcp">tcp (轻量 TCP 1-RTT)</option>
              </select>
            </div>
            <div class="form-row"><label>重选验证并发 (scan_probe_concurrency)</label><input class="input" type="number" v-model.number="sysConfig.scanner.scan_probe_concurrency" /></div>
            <div class="form-row"><label>健康巡检模式 (health_probe_mode)</label>
              <select class="input" v-model="sysConfig.scanner.health_probe_mode">
                <option value="masque_tunnel">masque_tunnel</option>
                <option value="tls_mtls">tls_mtls</option>
                <option value="tcp">tcp</option>
              </select>
            </div>
            <div class="form-row"><label>健康并发 (<label><input type="checkbox" v-model="sysConfig.scanner.health_concurrency_enabled" /> 启用</label>)</label>
              <input class="input" type="number" v-model.number="sysConfig.scanner.health_concurrency" :disabled="!sysConfig.scanner.health_concurrency_enabled" />
            </div>
            <div class="form-row"><label>恢复探测模式 (recovery_probe_mode)</label>
              <select class="input" v-model="sysConfig.scanner.recovery_probe_mode">
                <option value="masque_tunnel">masque_tunnel</option>
                <option value="tls_mtls">tls_mtls</option>
                <option value="tcp">tcp</option>
              </select>
            </div>
            <div class="form-row"><label>恢复并发 (<label><input type="checkbox" v-model="sysConfig.scanner.recovery_concurrency_enabled" /> 启用</label>)</label>
              <input class="input" type="number" v-model.number="sysConfig.scanner.recovery_concurrency" :disabled="!sysConfig.scanner.recovery_concurrency_enabled" />
            </div>
          </div>
          <div class="form-row"><label>验证地址 (check_url)</label><input class="input mono" v-model="sysConfig.scanner.check_url" /></div>
        </div>

        <!-- Card 3: Intervals, Recovery & Score Weights -->
        <div class="card">
          <strong style="display:block;margin-bottom:10px;">3. 巡检周期、冷却恢复与综合评分权重</strong>
          <div class="grid grid-2">
            <div class="form-row"><label><input type="checkbox" v-model="sysConfig.scanner.scan_interval_enabled" /> 定时重选间隔 (分钟)</label>
              <input class="input" type="number" v-model.number="sysConfig.scanner.scan_interval_min" :disabled="!sysConfig.scanner.scan_interval_enabled" />
            </div>
            <div class="form-row"><label>高频延迟监测周期 秒 (latency_monitor_interval_sec)</label><input class="input" type="number" v-model.number="sysConfig.scanner.latency_monitor_interval_sec" /></div>
            <div class="form-row"><label>健康巡检周期 秒 (health_interval_sec)</label><input class="input" type="number" v-model.number="sysConfig.scanner.health_interval_sec" /></div>
            <div class="form-row"><label>连续失败进入冷却阈值 (health_failures)</label><input class="input" type="number" v-model.number="sysConfig.scanner.health_failures" /></div>
            <div class="form-row"><label>冷却时长 分钟 (recovery_cooldown_min)</label><input class="input" type="number" v-model.number="sysConfig.scanner.recovery_cooldown_min" /></div>
            <div class="form-row"><label>冷却复活需连续成功 (recovery_successes)</label><input class="input" type="number" v-model.number="sysConfig.scanner.recovery_successes" /></div>
            <div class="form-row"><label>防抖切换领先分差 % (switch_score_delta_pct)</label><input class="input" type="number" v-model.number="sysConfig.scanner.switch_score_delta_pct" /></div>
            <div class="form-row"><label>切换防抖冷却 分钟 (switch_cooldown_min)</label><input class="input" type="number" v-model.number="sysConfig.scanner.switch_cooldown_min" /></div>
          </div>
          <div class="grid grid-4" style="margin-top:6px;">
            <div class="form-row"><label>带宽权重</label><input class="input" type="number" v-model.number="sysConfig.scanner.score_weights.bandwidth" /></div>
            <div class="form-row"><label>延迟权重</label><input class="input" type="number" v-model.number="sysConfig.scanner.score_weights.latency" /></div>
            <div class="form-row"><label>丢包罚分/1%</label><input class="input" type="number" v-model.number="sysConfig.scanner.score_weights.loss" /></div>
            <div class="form-row"><label>偏好机房分</label><input class="input" type="number" v-model.number="sysConfig.scanner.score_weights.colo" /></div>
          </div>
        </div>

        <!-- Card 4: Pre-pool Speed Test & Blacklist Revival -->
        <div class="card">
          <strong style="display:block;margin-bottom:10px;">4. 入池前带宽过滤与黑名单定时复活</strong>
          <div class="flex gap-3 wrap" style="margin-bottom:10px;">
            <label><input type="checkbox" v-model="sysConfig.scanner.speed_test.enabled" /> 启用入池前实测过滤 (speed_test)</label>
          </div>
          <div class="grid grid-2">
            <div class="form-row"><label>入池前最低带宽 Mbps (min_mbps)</label><input class="input" type="number" step="0.5" v-model.number="sysConfig.scanner.speed_test.min_mbps" /></div>
            <div class="form-row"><label>单节点测速超时 秒 (timeout_sec)</label><input class="input" type="number" v-model.number="sysConfig.scanner.speed_test.timeout_sec" /></div>
            <div class="form-row"><label>测速候选人数上限 (max_candidates)</label><input class="input" type="number" v-model.number="sysConfig.scanner.speed_test.max_candidates" /></div>
            <div class="form-row"><label>测速并发 (1-3)</label><input class="input" type="number" min="1" max="3" v-model.number="sysConfig.scanner.speed_test.concurrency" /></div>
          </div>
          <div class="form-row"><label>测速下载 URL (speed_test.url)</label><input class="input mono" v-model="sysConfig.scanner.speed_test.url" /></div>

          <hr style="border-color:var(--border);margin:14px 0;" />
          <div class="flex gap-3 wrap" style="margin-bottom:8px;">
            <label><input type="checkbox" v-model="sysConfig.scanner.blacklist_speed_test.enabled" /> 启用黑名单单 IP 定时测速复活 (blacklist_speed_test)</label>
          </div>
          <div class="grid grid-3">
            <div class="form-row"><label>检查间隔 (小时)</label><input class="input" type="number" v-model.number="sysConfig.scanner.blacklist_speed_test.interval_hours" /></div>
            <div class="form-row"><label>超时 (秒)</label><input class="input" type="number" v-model.number="sysConfig.scanner.blacklist_speed_test.timeout_sec" /></div>
            <div class="form-row"><label>并发 (1-2)</label><input class="input" type="number" min="1" max="2" v-model.number="sysConfig.scanner.blacklist_speed_test.concurrency" /></div>
          </div>
        </div>
      </div>

      <!-- Card 5: Post-Pool Speed Test + Mutually Exclusive 3 Lists -->
      <div class="card">
        <div class="flex between wrap gap-2" style="margin-bottom:12px;">
          <div>
            <strong>5. 入池后逐个带宽复测与三名单互斥管理</strong>
            <div class="muted" style="font-size:12px;">严格优先级去重: <span class="mono">ip_blacklist &gt; force_test_list &gt; exempt_list</span>；黑名单支持 IP 与 CIDR，强测/豁免仅自动操作单 IP。</div>
          </div>
          <div class="flex gap-2">
            <button class="btn btn-primary" @click="applyThreeLists">立即应用三名单</button>
            <button class="btn btn-danger" @click="clearThreeLists">一键清空三名单</button>
          </div>
        </div>

        <div class="flex gap-3 wrap" style="margin-bottom:10px;">
          <label><input type="checkbox" v-model="sysConfig.scanner.post_pool_speed_test.enabled" /> 启用入池后逐个复测</label>
          <label><input type="checkbox" v-model="sysConfig.scanner.post_pool_speed_test.auto_blacklist" /> 不达标自动加入黑名单 (auto_blacklist)</label>
          <label><input type="checkbox" v-model="sysConfig.scanner.post_pool_speed_test.exempt_enabled" /> 启用豁免名单 (exempt)</label>
          <label><input type="checkbox" v-model="sysConfig.scanner.post_pool_speed_test.exempt_direct_pool_enabled" /> 豁免独立直通池</label>
          <label><input type="checkbox" v-model="sysConfig.scanner.post_pool_speed_test.exempt_latency_filter_enabled" /> 豁免池先经延迟筛选</label>
          <label><input type="checkbox" v-model="sysConfig.scanner.post_pool_speed_test.exempt_recovery_evict_enabled" /> 豁免冷却过高自动剔除</label>
        </div>

        <div class="grid grid-4">
          <div class="form-row"><label>入池后复测最低 Mbps</label><input class="input" type="number" step="0.5" v-model.number="sysConfig.scanner.post_pool_speed_test.min_mbps" /></div>
          <div class="form-row"><label>入池后复测超时 秒</label><input class="input" type="number" v-model.number="sysConfig.scanner.post_pool_speed_test.timeout_sec" /></div>
          <div class="form-row"><label>豁免筛选延迟阈值 ms</label><input class="input" type="number" v-model.number="sysConfig.scanner.post_pool_speed_test.exempt_max_latency_ms" /></div>
          <div class="form-row"><label>豁免探测模式 / 并发</label>
            <div class="flex gap-2">
              <select class="input" v-model="sysConfig.scanner.post_pool_speed_test.exempt_probe_mode">
                <option value="tcp">tcp</option>
                <option value="tls_mtls">tls_mtls</option>
                <option value="masque_tunnel">masque_tunnel</option>
              </select>
              <input class="input" type="number" style="width:72px;" v-model.number="sysConfig.scanner.post_pool_speed_test.exempt_latency_concurrency" />
            </div>
          </div>
          <div class="form-row"><label>豁免统计窗口 (小时)</label><input class="input" type="number" v-model.number="sysConfig.scanner.post_pool_speed_test.exempt_recovery_window_hours" /></div>
          <div class="form-row"><label>豁免最大冷却占比 (0-1)</label><input class="input" type="number" step="0.05" v-model.number="sysConfig.scanner.post_pool_speed_test.exempt_recovery_max_ratio" /></div>
          <div class="form-row"><label>豁免最少样本数</label><input class="input" type="number" v-model.number="sysConfig.scanner.post_pool_speed_test.exempt_recovery_min_samples" /></div>
        </div>

        <div class="grid grid-3" style="margin-top:10px;">
          <div class="form-row">
            <label>黑名单 ip_blacklist (每行或逗号分隔，支持 CIDR；保存立即踢出)</label>
            <textarea class="input mono" rows="6" v-model="blacklistText" placeholder="162.159.198.99&#10;162.159.197.0/28"></textarea>
          </div>
          <div class="form-row">
            <label>强制复测名单 force_test_list (必测，不达标踢回黑名单)</label>
            <textarea class="input mono" rows="6" v-model="forceTestText" placeholder="162.159.198.207"></textarea>
          </div>
          <div class="form-row">
            <label>豁免名单 exempt_list (免测速、不占常规池配额)</label>
            <textarea class="input mono" rows="6" v-model="exemptText" placeholder="162.159.198.2"></textarea>
          </div>
        </div>
      </div>
    </div>

    <!-- TAB 3: OUTBOUNDS -->
    <div v-if="tab==='outbounds'" class="grid" style="gap:16px;">
      <div class="card flex between wrap gap-2">
        <div>
          <strong>链式代理出口节点（支持 VMess / VLESS / Trojan / SS / SOCKS5 / HTTP / Hysteria2 / TUIC / WireGuard）</strong>
          <div class="muted" style="font-size:12px;">开启「经由 WARP」后，流量将从客户端 → VPS → WARP MASQUE → 此海外代理 → 互联网。</div>
        </div>
        <div class="flex gap-2">
          <button class="btn btn-primary" @click="openNewOutbound">+ 新增出站节点</button>
          <button class="btn" @click="obImportModal=true">导入链接 / 订阅</button>
          <button class="btn" @click="grpForm={id:0,name:'自动优选组',tag:'',type:'urltest',member_tags:[],default_tag:''};grpModal=true">+ 新建策略组</button>
        </div>
      </div>

      <div class="card table-wrap">
        <table>
          <thead><tr><th>名称</th><th>Tag</th><th>协议</th><th>经由 WARP</th><th>实测 RTT</th><th>落地出口 IP / 地区</th><th>状态</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="ob in outbounds" :key="ob.id">
              <td><strong>{{ ob.name }}</strong></td>
              <td class="mono muted">{{ ob.tag }}</td>
              <td><span class="badge badge-blue">{{ ob.protocol }}</span></td>
              <td><span class="badge" :class="ob.detour_warp?'badge-green':'badge-muted'">{{ ob.detour_warp ? 'detour→WARP' : '直连/直出' }}</span></td>
              <td>{{ ob.last_rtt_ms ? Math.round(ob.last_rtt_ms)+' ms' : '-' }}</td>
              <td class="mono">{{ ob.last_exit_ip ? `${ob.last_exit_ip} (${ob.last_exit_country})` : (ob.last_error || '-') }}</td>
              <td><span class="badge" :class="ob.enabled?'badge-green':'badge-muted'">{{ ob.enabled ? '启用' : '停用' }}</span></td>
              <td class="flex gap-2">
                <button class="btn btn-sm btn-primary" @click="testOutbound(ob)">穿透WARP实测</button>
                <button v-if="ob.tag!=='warp-direct'" class="btn btn-sm" @click="editOutbound(ob)">编辑</button>
                <button v-if="ob.tag!=='warp-direct'" class="btn btn-sm btn-danger" @click="deleteOutbound(ob.id)">删除</button>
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
                <td class="mono">{{ g.member_tags_json }}</td>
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
          <div class="muted" style="font-size:12px;">
            聚合订阅: <span class="mono">{{ pageOrigin }}/api/sub/{{ status?.sub_token }}</span>
            <button class="btn btn-sm" style="margin-left:6px;" @click="copyText(`${pageOrigin}/api/sub/${status?.sub_token}`)">复制 URI 订阅</button>
            <button class="btn btn-sm" style="margin-left:4px;" @click="copyText(`${pageOrigin}/api/sub/${status?.sub_token}?format=clash`)">复制 Clash 订阅</button>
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
              <td class="flex gap-2">
                <button class="btn btn-sm btn-green" @click="openShare(inb)">二维码/链接</button>
                <button class="btn btn-sm" @click="editInbound(inb)">编辑</button>
                <button class="btn btn-sm btn-danger" @click="deleteInbound(inb.id)">删除</button>
              </td>
            </tr>
            <tr v-if="!inbounds.length"><td colspan="7" class="muted">暂无入站节点，点击右上角「新建入站节点」创建 VMess / VLESS / Trojan / Hysteria2 等入口。</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- TAB 5: SETTINGS & LOGS -->
    <div v-if="tab==='settings' && sysConfig" class="grid grid-2">
      <div class="card">
        <strong style="display:block;margin-bottom:12px;">WARP 与优选核心配置</strong>
        <div class="form-row"><label>IP 协议栈模式</label>
          <select class="input" v-model="sysConfig.warp.ip_mode">
            <option value="auto">自动 (auto)</option><option value="ipv4">仅 IPv4</option><option value="ipv6">仅 IPv6</option><option value="dual">双栈 (dual)</option>
          </select>
        </div>
        <div class="form-row"><label>传输协议偏好 (transport_pref)</label>
          <select class="input" v-model="sysConfig.warp.transport_pref">
            <option value="auto">自动优选 (WG + MASQUE 同池竞争)</option>
            <option value="wg">仅 WireGuard UDP (wg)</option>
            <option value="masque">仅 MASQUE (H3 + H2)</option>
            <option value="h3">仅 HTTP/3 (QUIC)</option>
            <option value="h2">仅 HTTP/2 (TCP 443)</option>
          </select>
        </div>
        <div class="grid grid-2">
          <div class="form-row"><label>默认 MASQUE SNI</label><input class="input" v-model="sysConfig.warp.default_sni" /></div>
          <div class="form-row"><label>WireGuard MTU</label><input class="input" type="number" v-model.number="sysConfig.warp.wg_mtu" /></div>
        </div>
        <div class="form-row">
          <label>WireGuard Reserved 字节 (留空默认无，格式如 12, 34, 56)</label>
          <div class="flex gap-2">
            <input class="input mono" v-model="wgReservedText" placeholder="可选 3 字节: 例如 12, 34, 56" />
            <button class="btn" @click="registerWG">{{ status?.runtime?.wg_registered ? '重注册/同步 WG' : '注册 WG 凭据' }}</button>
          </div>
        </div>
        <div class="form-row"><label>GitHub 加速镜像前缀 (国内 VPS 冷启动)</label><input class="input" v-model="sysConfig.network.github_mirror" placeholder="例如 https://ghfast.top/" /></div>
        <div class="form-row"><label>外部访问域名/IP (NAT VPS 端口映射填此项)</label><input class="input" v-model="sysConfig.network.external_host" /></div>
        <div class="grid grid-2">
          <div class="form-row"><label>定时扫描间隔 (分钟)</label><input class="input" type="number" v-model.number="sysConfig.scanner.scan_interval_min" /></div>
          <div class="form-row"><label>扫描并发 / 限速 (PPS)</label><input class="input" type="number" v-model.number="sysConfig.scanner.rate_limit_pps" /></div>
          <div class="form-row"><label>切换分数领先阈值 (%)</label><input class="input" type="number" v-model.number="sysConfig.scanner.switch_score_delta_pct" /></div>
          <div class="form-row"><label>切换冷却时间 (分钟)</label><input class="input" type="number" v-model.number="sysConfig.scanner.switch_cooldown_min" /></div>
        </div>
        <div class="flex gap-2">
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
        <div class="mono" style="background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:10px;height:560px;overflow-y:auto;font-size:12px;">
          <div v-for="(l, idx) in logs" :key="idx" style="margin-bottom:3px;">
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
        <h3>导入 WARP MASQUE Endpoint / CIDR</h3>
        <textarea class="input mono" rows="8" v-model="epImportPayload" placeholder="每行一个 IP、IP:Port 或 CIDR，例如：&#10;162.159.198.0/24&#10;162.159.198.1:8443"></textarea>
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
        <div class="grid grid-2">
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
        <div v-if="obForm.protocol==='wireguard'" class="grid grid-2">
          <div class="form-row"><label>本地内网地址</label><input class="input mono" v-model="obForm.wg_address" /></div>
          <div class="form-row"><label>Private Key</label><input class="input mono" v-model="obForm.wg_priv" /></div>
          <div class="form-row"><label>Peer Public Key</label><input class="input mono" v-model="obForm.wg_pub" /></div>
        </div>
        <div v-if="obForm.protocol!=='wireguard'" class="grid grid-2">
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
        <div class="grid grid-2">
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
        <div class="grid grid-2">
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
