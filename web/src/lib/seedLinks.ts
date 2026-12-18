import type { Interface, LiveLink } from './types.gen'

// What the router's own seed leaves out (internal/install/seed.go): a daemon owns these.
const SKIPPED_KINDS = new Set([
  'loopback',
  'wireguard',
  'ppp',
  'tun',
  'ovpn',
  'vxlan',
  'geneve',
  'gretap',
  'ip6gretap',
])
// Bridge ports a hypervisor, container runtime or overlay network adds and removes.
const DAEMON_PORT_KINDS = new Set(['veth', 'tun', 'tap', 'vxlan', 'geneve', 'gretap', 'ip6gretap'])
const TAILSCALE_DEVICE = 'tailscale0'

/** A bridge's ports that belong to the host, or a bond's ports. */
function hostPorts(l: LiveLink, links: LiveLink[]): LiveLink[] {
  const ports = links.filter((p) => p.master === l.name)
  return l.kind === 'bridge'
    ? ports.filter((p) => !DAEMON_PORT_KINDS.has(p.kind) && !p.wireless)
    : ports
}

const empty = (l: LiveLink, links: LiveLink[]) =>
  (l.kind === 'bridge' || l.kind === 'bond') && hostPorts(l, links).length === 0

/** Whether a VLAN is stacked on a link the seed leaves alone, or one that is not there. */
function onSkippedLink(l: LiveLink, links: LiveLink[]): boolean {
  const seen = new Set([l.name])
  let name = l.parent ?? ''
  while (!seen.has(name)) {
    seen.add(name)
    const parent = links.find((p) => p.name === name)
    if (
      !parent ||
      SKIPPED_KINDS.has(parent.kind) ||
      empty(parent, links) ||
      parent.master ||
      parent.wireless ||
      parent.name === TAILSCALE_DEVICE
    )
      return true
    if (parent.kind !== 'vlan') return false
    name = parent.parent ?? ''
  }
  return true
}

/** The links a first configuration can be built on, as the router's seed takes them. */
export function seedCandidates(links: LiveLink[]): LiveLink[] {
  return links.filter(
    (l) =>
      !SKIPPED_KINDS.has(l.kind) &&
      l.name !== TAILSCALE_DEVICE &&
      !l.master &&
      !l.wireless &&
      !empty(l, links) &&
      (l.kind !== 'vlan' || !onSkippedLink(l, links)),
  )
}

/** What a live VLAN, bridge or bond is made of, or '' for any other link. */
export function linkShape(l: LiveLink, links: LiveLink[]): string {
  const ports = () =>
    hostPorts(l, links)
      .map((p) => p.name)
      .join(', ')
  switch (l.kind) {
    case 'vlan':
      return `VLAN ${l.vlanId ?? 0} on ${l.parent ?? 'an unknown link'}`
    case 'bridge':
      return `bridge of ${ports()}`
    case 'bond':
      return `${l.bondMode ? l.bondMode + ' ' : ''}bond of ${ports()}`
  }
  return ''
}

/** What a configured VLAN, bridge or bond is made of, or '' for any other interface. */
export function interfaceShape(i: Interface): string {
  if (i.vlan) return `VLAN ${i.vlan.id} on ${i.vlan.parent}`
  if (i.bridge) return `bridge of ${(i.bridge.members ?? []).join(', ')}`
  if (i.bond)
    return `${i.bond.mode ? i.bond.mode + ' ' : ''}bond of ${(i.bond.members ?? []).join(', ')}`
  return ''
}
