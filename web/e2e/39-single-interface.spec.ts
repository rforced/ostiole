import type { SessionResponse } from '../src/lib/types.gen'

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
  await expect(page.getByRole('radio', { name: 'Router', exact: true })).toBeChecked()
  await page.getByRole('radio', { name: 'Single interface' }).check()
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
  await page.getByRole('button', { name: 'Preview' }).click()

  await expect(page.getByRole('heading', { name: 'What Will Be Applied' })).toBeVisible()
  const preview = page.getByRole('listitem')
  await expect(preview.filter({ hasText: /^Zone / })).toHaveCount(1)
  await expect(preview.filter({ hasText: /Zone wan/ })).toContainText('anti-lockout on')
  await expect(preview.filter({ hasText: /Zone lan/ })).toHaveCount(0)
  await expect(preview.filter({ hasText: /^Rule / })).toHaveCount(0)
  await expect(preview.filter({ hasText: 'DNS servers' })).toContainText('9.9.9.9')
  await expect(preview.filter({ hasText: 'stay open on' })).toContainText('from any address')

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
  expect(zones[0]?.antiLockout?.sources ?? []).toEqual([])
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
