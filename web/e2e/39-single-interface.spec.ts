import type { LiveLink, SessionResponse } from '../src/lib/types.gen'

import { expect, test } from './fixtures'
import { PASSWORD, getJSON, login, savedConfig, setupCode, sidebar } from './helpers'

test.describe.configure({ mode: 'serial' })
// A router nobody has set up yet, like 01-first-run's, taken the other way
// through the wizard. The starter reads the link that carries the default
// route, which the harness's network has, so no link is named here.
test.use({ seeded: false })

const handover = /Addressing is still with|A handover is waiting/

test('the wizard sets up a server with one interface, and only that', async ({ page, server }) => {
  await page.goto(`/setup#code=${setupCode(server.dir)}`)
  await page.getByLabel('Username').fill('admin')
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD)
  await page.getByLabel('Repeat password').fill(PASSWORD)
  await page.getByRole('button', { name: 'Create account and sign in' }).click()
  await expect(page).toHaveURL(/\/wizard$/)

  // Several links, so detection offers the router; the other choice is one click.
  const router = page.getByRole('radio', { name: 'Router', exact: true })
  const single = page.getByRole('radio', { name: 'Single interface' })
  await expect(router).toBeChecked()

  // A server with one NIC and a tunnel, a Tailscale node, and a bridge port beside it has one
  // interface: the others are not offered, and the one is chosen without a click.
  const live = '**/api/v1/interfaces/live'
  const links = await getJSON<LiveLink[]>(page.request, '/api/v1/interfaces/live')
  const nic = links.find((l) => l.kind !== 'loopback' && (l.addresses?.length ?? 0) > 0)
  if (!nic) throw new Error('the harness has no link with an address')
  const others: Partial<LiveLink>[] = [
    { name: 'wg0', kind: 'wireguard', addresses: ['10.66.0.1/24'] },
    { name: 'tailscale0', kind: 'tun', addresses: ['100.64.0.7/32'] },
    { name: 'port0', master: 'br0', addresses: [] },
  ]
  await page.route(live, (route) =>
    route.fulfill({ json: [nic, ...others.map((o) => ({ ...nic, ...o }))] }),
  )
  await page.reload()
  await expect(single).toBeChecked()
  await expect(router).toBeDisabled()
  await expect(page.getByRole('combobox', { name: 'Interface', exact: true })).toHaveValue(nic.name)
  await expect(page.locator('#single-interface option')).toHaveCount(2)
  await page.unroute(live)
  await page.reload()
  await expect(router).toBeChecked()

  await single.check()
  await expect(page.getByLabel('LAN interface')).toHaveCount(0)
  await expect(page.getByLabel('LAN address')).toHaveCount(0)
  await expect(page.getByRole('checkbox', { name: /Allow management from the WAN/ })).toHaveCount(0)
  await expect(page.getByRole('checkbox', { name: /Run DHCP and DNS/ })).toHaveCount(0)
  await expect(page.getByText('The web UI and SSH stay open on this interface.')).toBeVisible()
  // The browser reaches the server on the loopback, as through a tunnel, where no source can
  // match it: the hint says so rather than offering that address.
  const me = await getJSON<SessionResponse>(page.request, '/api/v1/auth/me')
  expect(me.address).toMatch(/^(127\.|::1$)/)
  await expect(
    page.getByText('The router cannot see your address on this connection'),
  ).toBeVisible()
  await expect(page.getByText('Yours is')).toHaveCount(0)
  // The server runs with no network backend, so there is no handover to report.
  await expect(page.getByText(handover)).toHaveCount(0)

  await page.getByLabel('Hostname').fill('vps')
  const previewButton = page.getByRole('button', { name: 'Preview' })
  await previewButton.click()

  await expect(page.getByRole('heading', { name: 'What Will Be Applied' })).toBeVisible()
  const preview = page.getByRole('listitem')
  await expect(preview.filter({ hasText: /^\s*Zone / })).toHaveCount(1)
  await expect(preview.filter({ hasText: /Zone wan/ })).toContainText('anti-lockout on')
  await expect(preview.filter({ hasText: /Zone wan/ })).toContainText('external (outbound NAT)')
  await expect(preview.filter({ hasText: /Zone lan/ })).toHaveCount(0)
  await expect(preview.filter({ hasText: /^\s*Rule / })).toHaveCount(0)
  // Quad9 over the family the link has: IPv4 unless the host has none.
  const kept = await preview.filter({ hasText: / in wan: IPv4 / }).innerText()
  const quad9 = /IPv4 none/.test(kept) ? '2620:fe::fe' : '9.9.9.9'
  await expect(preview.filter({ hasText: 'DNS servers' })).toContainText(quad9)
  const open = preview.filter({ hasText: 'stay open on' })
  await expect(open).toContainText('from any address')

  // A list limits management to it, and one family leaves the other closed. The lockout
  // guard spares a client on the loopback, which this browser is, so it cannot be provoked here.
  const sources = page.getByLabel('Management sources')
  await sources.fill('banana')
  await previewButton.click()
  await expect(page.getByRole('alert')).toContainText('invalid address "banana"')
  await expect(page.getByRole('heading', { name: 'What Will Be Applied' })).toHaveCount(0)
  await sources.fill('198.51.100.7')
  await previewButton.click()
  await expect(open).toContainText('from 198.51.100.7 (IPv6 closed)')
  await sources.fill('198.51.100.7, 2001:db8::/32')
  await previewButton.click()
  await expect(open).toContainText('from 198.51.100.7, 2001:db8::/32.')
  await expect(open).not.toContainText('closed')

  await page.getByRole('button', { name: /Apply with 90s confirmation/ }).click()
  const pending = page.getByRole('status')
  await expect(pending).toContainText('awaiting confirmation')
  await pending.getByRole('button', { name: 'Confirm' }).click()
  await expect(page).toHaveURL(/\/$/)
  await expect(page.getByRole('heading', { name: 'Dashboard', level: 1 })).toBeVisible()

  const config = await savedConfig(page.request)
  const zones = config.zones ?? []
  expect(zones.map((z) => z.name)).toEqual(['wan'])
  expect(zones[0]?.external).toBe(true)
  expect(zones[0]?.antiLockout?.enabled).toBe(true)
  expect(zones[0]?.antiLockout?.sources).toEqual(['198.51.100.7', '2001:db8::/32'])
  expect((config.interfaces ?? []).map((i) => i.zone)).toEqual(['wan'])
  expect(config.rules ?? []).toEqual([])
  expect(config.services.dhcp.enabled).toBe(false)
  expect(config.services.dns.enabled).toBe(false)
  expect(config.system.dnsServers ?? []).not.toEqual([])
})

test('the host page has no handover to report when nothing manages the network', async ({
  page,
}) => {
  await login(page)
  await sidebar(page, 'System', 'Operating System')
  await expect(page.getByText('Addresses', { exact: true })).toBeVisible()
  await expect(page.getByText(handover)).toHaveCount(0)
})
