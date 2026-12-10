import type { Endpoint } from '@/lib/types.gen'

/** One side of a rule the way the Rules table says it: who, and the ports after a colon. */
export function describeEndpoint(ep: Endpoint | undefined, ports: boolean, destZone = '') {
  let who = 'any'
  if (ep?.self) who = 'this router'
  else if (ep?.alias) who = `@${ep.alias}`
  else if (ep?.peer) who = ep.peer.replace(/^([^/]*)\/(.*)$/, '$2 on $1')
  else if (ep?.addresses?.length) who = ep.addresses.join(', ')
  else if (destZone) who = `zone ${destZone}`
  if (ep?.notAddresses) who = `not ${who}`
  let p = ''
  if (ep?.portAlias) p = `@${ep.portAlias}`
  else if (ep?.ports?.length) p = ep.ports.join(', ')
  if (p && ep?.notPorts) p = `not ${p}`
  return ports && p ? `${who} : ${p}` : who
}
