import type { ChartSeries } from '@/components/chartTypes'
import { SPANS } from '@/lib/chart'
import { formatDuration, formatMs } from '@/lib/format'
import { isTunnel, portMaster } from '@/lib/interfaces'
import type { Config, DetectedGatewayReply, Gateway, GatewayEvent } from '@/lib/types.gen'
import { formatAddress, parseAddress } from '@/lib/wgconf'

export type { GatewayEvent }

/** How often a gateway is probed unless it says, in seconds (model.DefaultProbeSeconds). */
export const DEFAULT_PROBE_SECONDS = 30

/** Seconds a point covers in a day's and a month's window: a minute, an hour. */
export const STEPS: Record<string, number> = { '24h': 60, '30d': 3600 }

/**
 * Seconds a point covers in a window: over five minutes, one probe.
 * @param every the gateway's seconds between probes
 */
export function stepOf(window: string, every?: number) {
  return window === '5m' ? every || DEFAULT_PROBE_SECONDS : STEPS[window]
}

/** The families a gateway is probed in, in the order they are charted. */
export const FAMILIES = ['IPv4', 'IPv6']

/** The chart's colours, a family each: Traffic's two. */
const COLORS: Record<string, string> = { IPv4: 'var(--chart-down)', IPv6: 'var(--chart-up)' }

/** The lost bars' colours, a family each, in the red of a gateway that is down. */
const LOSS_COLORS: Record<string, string> = {
  IPv4: 'var(--chart-loss)',
  IPv6: 'var(--chart-loss-2)',
}

/** What each kind of event says, as the router searches it (gateway.eventWords). */
export const EVENT_WORDS: Record<string, string> = {
  down: 'down',
  up: 'up again',
  never: 'never answered',
  answered: 'answered',
  'family-down': 'stopped answering',
  'family-up': 'answering again',
  'family-never': 'never answered',
  monitor: 'monitor changed',
  slow: 'slow',
  'slow-end': 'no longer slow',
  lossy: 'losing packets',
  'lossy-end': 'no longer losing packets',
  demoted: 'default route set aside',
  restored: 'default route put back',
}

/**
 * What an event's row says happened.
 */
export function eventText(e: GatewayEvent): string {
  const over = e.span ? ` over ${formatDuration(e.span)}` : ''
  switch (e.kind) {
    case 'down':
      return 'Down'
    case 'up':
      return 'Up again'
    case 'never':
      return 'Never answered'
    case 'answered':
      return 'Answered'
    case 'family-down':
      return `${e.family} stopped answering`
    case 'family-up':
      return `${e.family} answering again`
    case 'family-never':
      return `${e.family} never answered`
    case 'monitor':
      return `Monitor changed to ${e.monitor || 'the next hop'}, was ${e.was || 'the next hop'}`
    case 'slow':
      return `${e.family} slow, ${formatMs(e.latencyMs)} on average${over}, above ${e.limit} ms`
    case 'slow-end':
      return `${e.family} no longer slow`
    case 'lossy':
      return `${e.family} losing packets, ${Math.round(e.lossPercent ?? 0)}% lost${over}, above ${e.limit}%`
    case 'lossy-end':
      return `${e.family} no longer losing packets`
    case 'demoted':
      return e.family ? `${e.family} default route set aside` : 'Default route set aside'
    case 'restored':
      return e.family ? `${e.family} default route put back` : 'Default route put back'
  }
  return e.kind
}

/**
 * The values an event's row shows, as the router searches them.
 */
export function eventValues(e: GatewayEvent) {
  return [e.gateway, e.family, EVENT_WORDS[e.kind], e.error, e.monitor, e.was]
}

/**
 * How long the state an event ended lasted: 4m, 1h 2m.
 */
export function eventFor(e: GatewayEvent): string {
  return e.for ? formatDuration(e.for) : ''
}

/**
 * What a gateway's figures are measured to: its monitor, or its next hops.
 * @param families how many families it is probed in
 */
export function measured(monitor?: string, families = 1) {
  if (monitor) return `to ${monitor}`
  return families > 1 ? 'to both next hops' : 'to the next hop'
}

/**
 * What the monitor made of a gateway, or of one family of it.
 */
export function stateOf(s: { online?: boolean; unknown?: boolean; neverAnswered?: boolean }) {
  if (s.unknown) return 'probing'
  if (s.online) return 'up'
  if (s.neverAnswered) return 'never answered'
  return 'down'
}

/**
 * What to do about a gateway that never answered.
 * @param g the configured gateway
 * @param status the live status when known
 */
export function neverHint(g: { monitor?: string }, status?: { lastError?: string } | null) {
  if (g.monitor) return 'Check the monitor address, or remove the gateway.'
  if (
    status?.lastError === 'no gateway address yet' ||
    status?.lastError === 'gateway address lost'
  ) {
    return 'No next hop yet. Check the line or its lease.'
  }
  return 'Next hop does not answer ping. Set a monitor address to track it.'
}

/**
 * The chart's rows from a history report: [t, mean, low, high] for each
 * family, then each family's share lost. A family with nothing at a moment
 * is undefined there, so its line goes on; one that went unanswered is
 * null, so its line breaks.
 */
export function historyRows(report: {
  families: Array<{ family: string; points: Array<Array<number | null>> }>
}) {
  const fams = FAMILIES.filter((f) => report.families.some((r) => r.family === f))
  const width = 1 + fams.length * 4
  const rows = new Map<number | null | undefined, Array<number | null | undefined>>()
  fams.forEach((family, k) => {
    const r = report.families.find((x) => x.family === family)
    if (!r) return
    for (const [t, mean, low, high, loss] of r.points) {
      let row = rows.get(t)
      if (!row) {
        row = Array<number | null | undefined>(width).fill(undefined)
        row[0] = t
        rows.set(t, row)
      }
      row[1 + k * 3] = mean
      row[2 + k * 3] = low
      row[3 + k * 3] = high
      row[1 + fams.length * 3 + k] = loss
    }
  })
  return { families: fams, rows: [...rows.values()].sort((a, b) => (a[0] ?? 0) - (b[0] ?? 0)) }
}

/**
 * The lines and bars that chart those rows.
 */
export function historySeries(families: string[]) {
  return {
    series: families.map((f, k): ChartSeries => ({
      index: 1 + k * 3,
      name: f,
      color: COLORS[f] ?? 'currentColor',
      band: [2 + k * 3, 3 + k * 3],
    })),
    bars: families.map((f, k) => ({
      index: 1 + families.length * 3 + k,
      name: `${f} lost`,
      color: LOSS_COLORS[f] ?? 'currentColor',
    })),
  }
}

/**
 * Rows with a probe added, as the stream sends it, and those older than
 * the window let go.
 */
export function addProbe(
  rows: Array<Array<number | null | undefined>>,
  families: string[],
  p: { family: string; time: string; latencyMs?: number; lost?: boolean },
  window: string,
) {
  const k = families.indexOf(p.family)
  if (k < 0) return rows
  const t = Math.round(Date.parse(p.time) / 1000)
  const ms = p.lost ? null : (p.latencyMs ?? 0)
  const span = SPANS[window]
  if (span === undefined) return rows
  const cut = t - span
  const kept = rows.filter((r) => (r[0] ?? 0) >= cut)
  let row = kept.find((r) => r[0] === t)
  if (!row) {
    row = Array(1 + families.length * 4).fill(undefined)
    row[0] = t
    kept.push(row)
  }
  row[1 + k * 3] = ms
  row[2 + k * 3] = ms
  row[3 + k * 3] = ms
  row[1 + families.length * 3 + k] = p.lost ? 100 : 0
  return kept
}

/**
 * A family's figures over rows at five minutes: the mean and worst round
 * trip of what answered, and the share lost.
 * @param k the family's place
 * @param count how many families
 */
export function probeFigures(
  rows: Array<Array<number | null | undefined>>,
  k: number,
  count: number,
) {
  let sent = 0
  let lost = 0
  let sum = 0
  let worst = 0
  for (const r of rows) {
    const v = r[1 + k * 3]
    if (v === undefined) continue
    sent++
    if (v === null || r[1 + count * 3 + k] === 100) {
      lost++
      continue
    }
    sum += v
    worst = Math.max(worst, v)
  }
  const answered = sent - lost
  return {
    sent,
    mean: answered ? sum / answered : 0,
    worst,
    loss: sent ? (lost / sent) * 100 : 0,
  }
}

/** The address modes whose other end says where to send traffic (model.LearnsRoute). */
const LEARNS_ROUTE = new Set(['dhcp', 'slaac', 'ppp'])

/**
 * The families a gateway carries the main table's default route in, as
 * the server's Config.DefaultRouteFamilies reads them: its address's, or
 * each its interface learns a route in. A tunnel, Tailscale, OpenVPN,
 * disabled interface, or port carries none.
 */
export function gatewayDefaultRouteFamilies(
  cfg: Config | null | undefined,
  g: Pick<Gateway, 'interface' | 'address'>,
): { v4: boolean; v6: boolean } {
  if (!cfg) return { v4: false, v6: false }
  const iface = (cfg.interfaces ?? []).find((i) => i.name === g.interface)
  if (iface && (!iface.enabled || iface.openvpn || iface.tailscale)) {
    return { v4: false, v6: false }
  }
  if (portMaster(cfg, g.interface)) return { v4: false, v6: false }
  const address = (g.address ?? '').trim()
  if (address) {
    const bits = parseAddress(address)?.bits
    return { v4: bits === 32, v6: bits === 128 }
  }
  if (!iface) return { v4: true, v6: true }
  if (isTunnel(iface)) return { v4: false, v6: false }
  const learns = (mode?: string) => !mode || LEARNS_ROUTE.has(mode)
  return { v4: learns(iface.ipv4?.mode), v6: learns(iface.ipv6?.mode) }
}

/** Whether some family has two enabled gateways, so a default route has somewhere to move. */
export function canFailover(cfg: Config | null | undefined): boolean {
  let n4 = 0
  let n6 = 0
  for (const g of cfg?.gateways ?? []) {
    if (!g.enabled) continue
    const { v4, v6 } = gatewayDefaultRouteFamilies(cfg, g)
    if (v4) n4++
    if (v6) n6++
  }
  return n4 > 1 || n6 > 1
}

/**
 * Whether a gateway owns a default route the router found: one on its
 * interface through its address, or, with none, in a family it learns.
 */
export function gatewayClaimsRoute(
  cfg: Config | null | undefined,
  g: Gateway,
  d: Pick<DetectedGatewayReply, 'interface' | 'address' | 'family'>,
): boolean {
  if (g.interface !== d.interface) return false
  const address = (g.address ?? '').trim()
  if (address) {
    const parsed = parseAddress(address)
    if ((parsed ? formatAddress(parsed) : address) !== d.address) return false
  }
  const family = routeFamily(d)
  const { v4, v6 } = gatewayDefaultRouteFamilies(cfg, g)
  return (family === 'IPv4' && v4) || (family === 'IPv6' && v6)
}

function routeFamily(d: Pick<DetectedGatewayReply, 'address' | 'family'>) {
  return d.family || (parseAddress(d.address)?.bits === 128 ? 'IPv6' : 'IPv4')
}

function isDynamicRoute(
  cfg: Config | null | undefined,
  d: Pick<DetectedGatewayReply, 'interface' | 'address' | 'protocol'>,
): boolean {
  if (d.protocol === 'dhcp' || d.protocol === 'ra' || !d.address) return true
  if (d.protocol === 'boot') {
    const iface = (cfg?.interfaces ?? []).find((i) => i.name === d.interface)
    if (iface?.pppoe) return true
  }
  return false
}

/**
 * Why no gateway can follow a detected route, or '' when one can, as
 * gateway.Followable decides. A dynamic or device-only route is adopted
 * without its address, and such a gateway carries only the families its
 * interface learns.
 */
export function unfollowableReason(
  cfg: Config | null | undefined,
  d: Pick<DetectedGatewayReply, 'interface' | 'address' | 'family' | 'protocol'>,
): string {
  if (!cfg) return ''
  const master = portMaster(cfg, d.interface)
  if (master) return `${d.interface} is part of ${master}, so no gateway can follow this route.`
  const iface = (cfg.interfaces ?? []).find((i) => i.name === d.interface)
  if (!iface) return `${d.interface} is not set up here, so no gateway can follow this route.`
  if (isTunnel(iface)) return `${d.interface} is a tunnel, so no gateway can follow this route.`
  if (iface.tailscale) return `${d.interface} is Tailscale, so no gateway can follow this route.`
  if (!iface.enabled) return `${d.interface} is off, so no gateway can follow this route.`
  if (!isDynamicRoute(cfg, d)) return ''
  const family = routeFamily(d)
  const { v4, v6 } = gatewayDefaultRouteFamilies(cfg, { interface: d.interface })
  if ((family === 'IPv4' && v4) || (family === 'IPv6' && v6)) return ''
  return `${d.interface} learns no ${family} routes, so no gateway can follow this route.`
}

/** The default gateway name for an interface, mirroring model.GatewayNameFor. */
export function gatewayNameFor(iface: string): string {
  const out = [...iface]
    .map((ch) => {
      const c = ch.codePointAt(0) ?? 0
      if ((c >= 97 && c <= 122) || (c >= 48 && c <= 57)) return ch
      if (c >= 65 && c <= 90) return ch.toLowerCase()
      return '_'
    })
    .join('')
  if (!out || out[0]! < 'a' || out[0]! > 'z') return 'gw_gw'
  return `gw_${out}`
}

/**
 * The gateway a detected route would become in cfg, picking a free name
 * across gateways and gateway groups and the next priority. Mirrors
 * gateway.Suggest.
 */
export function suggestGateway(
  cfg: Config | null | undefined,
  d: Pick<DetectedGatewayReply, 'interface' | 'address' | 'protocol'>,
): Gateway {
  const taken = new Set<string>([
    ...(cfg?.gateways ?? []).map((g) => g.name),
    ...(cfg?.gatewayGroups ?? []).map((g) => g.name),
  ])
  const base = gatewayNameFor(d.interface)
  let name = base
  for (let i = 2; taken.has(name); i++) {
    name = `${base}${i}`
  }
  const gw: Gateway = {
    name,
    enabled: true,
    interface: d.interface,
  }
  const priority = Math.min((cfg?.gateways ?? []).length, 255)
  if (priority > 0) gw.priority = priority
  if (!isDynamicRoute(cfg, d) && d.address) {
    gw.address = d.address
  }
  return gw
}
