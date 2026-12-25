import { useConfigStore } from '@/stores/config'

/** How a reference to an item reads, by the kind it names. */
export const KIND_LABEL: Record<string, string> = {
  rule: 'Rule',
  site: 'Site',
  waf: 'WAF profile',
  portForward: 'Port forward',
  outboundRule: 'Outbound rule',
  oneToOne: '1:1 NAT',
  alias: 'Alias',
  zone: 'Zone',
  interface: 'Interface',
}

/** The services a risk can name: how each reads, and the page it lives on. */
const SERVICES: Record<string, { label: string; to: string }> = {
  dns: { label: 'DNS service', to: '/services/dns' },
  ntp: { label: 'NTP service', to: '/services/time' },
}

/** How a reference reads as a link: the kind's word and the name, or the service's own name. */
export const refLabel = (kind: string, ref: string) =>
  kind === 'service' ? (SERVICES[ref]?.label ?? ref) : `${KIND_LABEL[kind] ?? kind} ${ref}`

/**
 * Where a reference to an item leads, when the draft holds that item; null
 * otherwise. A reference to something only the saved configuration has, or to
 * nothing, stays text.
 */
export function useRefLink() {
  const config = useConfigStore()
  return (kind: string, ref: string | undefined): string | null => {
    if (!ref) return null
    switch (kind) {
      case 'rule': {
        const r = config.rules.find((x) => x.id === ref)
        return r ? `/firewall/rules#${r.zone}` : null
      }
      case 'site':
        return (config.proxy.sites ?? []).some((s) => s.id === ref) ? '/services/proxy#sites' : null
      case 'waf':
        return (config.proxy.wafProfiles ?? []).some((p) => p.id === ref)
          ? '/services/proxy#waf'
          : null
      case 'alias':
        return config.aliases.some((a) => a.name === ref) ? '/firewall/aliases' : null
      case 'portForward':
        return (config.nat.portForwards ?? []).some((f) => f.id === ref) ? '/firewall/nat' : null
      case 'outboundRule':
        return (config.nat.outbound.rules ?? []).some((o) => o.id === ref) ? '/firewall/nat' : null
      case 'oneToOne':
        return (config.nat.oneToOne ?? []).some((o) => o.id === ref) ? '/firewall/nat' : null
      case 'zone':
        return config.zones.some((z) => z.name === ref) ? '/interfaces#zones' : null
      case 'service':
        return SERVICES[ref]?.to ?? null
      case 'interface':
        return config.interfaces.some((i) => i.name === ref) ? '/interfaces' : null
      default:
        return null
    }
  }
}
