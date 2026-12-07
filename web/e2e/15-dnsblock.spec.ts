import { createServer, type Server } from 'node:http'

import { expect, test } from './fixtures'
import { applyAndConfirm, login, reconfigure, shot, showSystemRules } from './helpers'

test.describe.configure({ mode: 'serial' })

// A local stand-in for a published blocklist, so the test never reaches out
// to the internet. It is written as a hosts file, the commonest shape, with
// the loopback entries a real one carries.
let lists: Server | undefined
let listURL = ''
let served = 0
/** Held open on request, so the in-flight state can be looked at. */
let delayMs = 0

test.beforeAll(async () => {
  const server = createServer((_req, res) => {
    served++
    const reply = () => {
      res.writeHead(200, { 'Content-Type': 'text/plain' })
      res.end(
        '# Title: a list\n' +
          '127.0.0.1 localhost\n' +
          '0.0.0.0 ads.example.com\n' +
          '0.0.0.0 www.ads.example.com\n' +
          '0.0.0.0 tracker.example.net\n',
      )
    }
    if (delayMs) setTimeout(reply, delayMs)
    else reply()
  })
  lists = server
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('the stand-in has no port')
  listURL = `http://127.0.0.1:${address.port}/hosts.txt`
})

test.afterAll(() => lists?.close())

test('subscribe to a blocklist, fetch it, and ask why a name is blocked', async ({ page }) => {
  await login(page)
  await page.goto('/services/dns')
  await expect(page.getByRole('heading', { name: 'DNS', level: 1 })).toBeVisible()

  await page.getByRole('tab', { name: 'Blocking' }).click()
  await page.getByLabel('Block lists enabled').check()

  await page.getByRole('button', { name: 'Add list' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Name', { exact: true }).fill('house')
  await dialog.getByLabel('Description').fill('A list from somewhere')
  await dialog.getByLabel('Fetch from').fill(listURL)
  await dialog.getByRole('button', { name: 'Save to draft' }).click()

  const row = page.getByRole('row').filter({ hasText: 'house' })
  // The router only knows about lists that have been applied, so it says that
  // rather than "not fetched yet", which would invite a pointless refresh.
  await expect(row).toContainText('not applied yet')
  await page.screenshot({ path: shot('50-dnsblock-lists'), fullPage: true })

  await applyAndConfirm(page)

  // Fetch it. The list is only reached now, not while it was a draft.
  const before = served
  await page.getByRole('button', { name: 'Refresh lists' }).click()
  await expect(row).toContainText('2', { timeout: 15_000 })
  expect(served).toBeGreaterThan(before)

  // Two names, not three: www.ads.example.com is covered by its parent.
  await expect(row).not.toContainText('not applied yet')
  await expect(row).toContainText('hosts')

  // The names can be read, and a name finds the entry that blocks it.
  await row.getByRole('button', { name: '2 names on house' }).click()
  const names = page.getByRole('dialog', { name: 'Names on house' })
  const held = names.getByRole('list', { name: 'Names' })
  await expect(held.getByRole('listitem')).toHaveText(['ads.example.com', 'tracker.example.net'])
  await names.getByLabel('Search').fill('deep.ads.example.com')
  await expect(held.getByRole('listitem')).toHaveText(['ads.example.com'])
  await page.screenshot({ path: shot('50-dnsblock-names'), fullPage: true })
  await names.getByRole('button', { name: 'Close' }).last().click()
  await expect(names).toHaveCount(0)
})

test('the lookup says which list blocks a name, and an allow entry beats it', async ({ page }) => {
  await login(page)
  await page.goto('/services/dns#blocking')

  const query = page.getByLabel('Name', { exact: true })
  await query.fill('deep.ads.example.com')
  await page.getByRole('button', { name: 'Look up' }).click()

  const result = page.getByText('deep.ads.example.com', { exact: false }).last()
  await expect(result).toBeVisible()
  await expect(page.getByText('Blocked: a list has ads.example.com, which covers it')).toBeVisible()
  await expect(page.getByText('house', { exact: false }).last()).toBeVisible()
  await page.screenshot({ path: shot('51-dnsblock-lookup'), fullPage: true })

  // Allowing the parent lets the child back through.
  await page.getByLabel('Allow', { exact: true }).fill('ads.example.com')
  await applyAndConfirm(page)

  await query.fill('deep.ads.example.com')
  await page.getByRole('button', { name: 'Look up' }).click()
  await expect(page.getByText('Not blocked: Exceptions allow ads.example.com')).toBeVisible()
})

test('a list of AI services blocks their names until it is switched off', async ({ page }) => {
  await login(page)
  await page.goto('/services/dns#blocking')

  await page.getByRole('button', { name: 'Add list' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Start from a published list').selectOption(':ai-services')
  await expect(dialog.getByLabel('Fetch from')).toHaveCount(0)
  await dialog.getByLabel('ChatGPT', { exact: true }).check()
  await dialog.getByRole('button', { name: 'Save to draft' }).click()

  const row = page.getByRole('row').filter({ hasText: 'ai_services' })
  await expect(row).toContainText('AI services: ChatGPT')
  await expect(row).toContainText('built in')
  await applyAndConfirm(page)

  const query = page.getByLabel('Name', { exact: true })
  await query.fill('ios.chat.openai.com')
  await page.getByRole('button', { name: 'Look up' }).click()
  await expect(
    page.getByText('Blocked: a list has chat.openai.com, which covers it.'),
  ).toBeVisible()

  await row.getByLabel('ai_services enabled').uncheck()
  await applyAndConfirm(page)
  await query.fill('ios.chat.openai.com')
  await page.getByRole('button', { name: 'Look up' }).click()
  await expect(page.getByText('Not blocked: no list has it.')).toBeVisible()
})

test('a name this router answers for is never blocked', async ({ page }) => {
  await login(page)
  await page.goto('/services/dns#blocking')

  // The router's own name: the wizard called it edge, in the domain lan.
  await page.getByLabel('Allow', { exact: true }).fill('ads.example.com')
  await page.getByLabel('Block', { exact: true }).fill('edge.lan')
  await page.getByRole('button', { name: /Apply with \d+s confirmation/ }).click()
  await expect(page.getByRole('alert')).toContainText('take the UI away')
  await page.getByRole('button', { name: 'Discard' }).click()
})

test('enforcement renders firewall rules that keep clients on this resolver', async ({ page }) => {
  await login(page)
  await page.goto('/services/dns#enforcement')

  await page.getByLabel(/Send all plain DNS to this router/).check()
  await page.getByLabel(/Block DNS over TLS/).check()
  await page.getByLabel(/Ask Firefox not to turn on DNS over HTTPS/).check()
  // Every zone that is not external is enforced until one is picked.
  await expect(page.getByRole('checkbox', { name: 'lan', exact: true })).toBeChecked()
  await expect(page.getByRole('checkbox', { name: 'wan', exact: true })).toHaveCount(0)
  await page.screenshot({ path: shot('52-dnsblock-enforcement'), fullPage: true })

  await applyAndConfirm(page)

  await page.goto('/diagnostics/ruleset')
  await page.getByRole('button', { name: 'Show confirmed ruleset' }).click()
  const ruleset = page.locator('pre')
  await expect(ruleset).toContainText('chain block_dns')
  await expect(ruleset).toContainText(
    'tcp dport 853 counter reject with tcp reset comment "block:dot:lan"',
  )
  await expect(ruleset).toContainText('redirect to :53 comment "block:dns-redirect:lan"')
})

test('a destination exception lets one address through the DoH block', async ({ page }) => {
  await login(page)
  // A site that shares a range with the DoH servers.
  await reconfigure(page.request, (config) => {
    config.aliases = [
      ...(config.aliases ?? []),
      { name: 'doh_servers', type: 'hosts', entries: ['198.51.100.0/24'] },
      { name: 'work_site', type: 'hosts', entries: ['198.51.100.7'] },
    ]
  })
  await page.goto('/services/dns#enforcement')

  const doh = page.getByLabel('Block traffic to DNS over HTTPS servers', { exact: true })
  const destinations = page.getByLabel('Except these destinations', { exact: true })
  await doh.selectOption('doh_servers')
  await destinations.selectOption('work_site')
  await expect(doh).toHaveValue('doh_servers')
  await expect(destinations).toHaveValue('work_site')
  await expect(page.getByLabel('Except these clients', { exact: true })).toHaveValue('')
  await page.screenshot({ path: shot('52-dnsblock-exceptions'), fullPage: true })

  await applyAndConfirm(page)

  // The exception returns before the block, and before the redirect.
  await page.goto('/diagnostics/ruleset')
  await page.getByRole('button', { name: 'Show confirmed ruleset' }).click()
  const ruleset = page.locator('pre')
  await expect(ruleset).toContainText(
    /ip daddr @alias_work_site_v4 counter return comment "block:exempt-dst"[\s\S]*ip daddr @alias_doh_servers_v4 meta l4proto tcp counter reject with tcp reset comment "block:doh:lan"/,
  )
  await expect(ruleset).toContainText(
    /ip daddr @alias_work_site_v4 counter return comment "block:dns-exempt-dst"[\s\S]*comment "block:dns-redirect:lan"/,
  )

  await page.goto('/firewall/rules#lan')
  await showSystemRules(page)
  const dohRow = page.getByRole('row').filter({ hasText: 'DNS over HTTPS servers' })
  await expect(dohRow).toContainText('@doh_servers not @work_site')
  const dotRow = page.getByRole('row').filter({ hasText: 'DNS over TLS' })
  await expect(dotRow).toContainText('not @work_site : 853')
})

test('a refresh shows it is working and says what it did', async ({ page }) => {
  await login(page)
  await page.goto('/services/dns#blocking')

  const refresh = page.getByRole('button', { name: 'Refresh lists' })
  await expect(refresh).toBeEnabled()

  // Hold the list server open so the in-flight state is not a race.
  delayMs = 2500
  await refresh.click()

  const working = page.getByRole('button', { name: 'Refreshing…' })
  await expect(working).toBeVisible()
  await expect(working).toBeDisabled()
  await expect(page.getByText('Fetching every list')).toBeVisible()
  // The per-row control is out of action too, so it cannot be mashed.
  await expect(
    page
      .getByRole('row')
      .filter({ hasText: 'house' })
      .getByRole('button', { name: 'Refresh', exact: true }),
  ).toBeDisabled()

  delayMs = 0
  await expect(refresh).toBeEnabled({ timeout: 20_000 })
  // The list has not moved since the last test, and it says so rather than
  // leaving the button looking like it did nothing.
  await expect(page.getByText(/Refreshed: .*unchanged/)).toBeVisible()
})

test('turning the lists off leaves enforcement in force and says why a refresh fetched nothing', async ({
  page,
}) => {
  await login(page)
  await page.goto('/services/dns#blocking')
  await page.getByLabel('Block lists enabled').uncheck()
  await applyAndConfirm(page)

  await page.getByRole('button', { name: 'Refresh lists' }).click()
  await expect(page.getByText('block lists are off, so nothing was fetched')).toBeVisible()

  // The lookup says which kind of off it is.
  await page.goto('/services/dns#blocking')
  await page.getByLabel('Name', { exact: true }).fill('tracker.example.net')
  await page.getByRole('button', { name: 'Look up' }).click()
  await expect(page.getByText('Not blocked: block lists are off.')).toBeVisible()

  // Enforcement is its own setting: the rules the previous test put in
  // place are still there with the lists off.
  await page.goto('/diagnostics/ruleset')
  await page.getByRole('button', { name: 'Show confirmed ruleset' }).click()
  const ruleset = page.locator('pre')
  await expect(ruleset).toContainText('chain block_dns')
  await expect(ruleset).toContainText('redirect to :53 comment "block:dns-redirect:lan"')

  // Put it back for anything that runs after this.
  await page.goto('/services/dns#blocking')
  await page.getByLabel('Block lists enabled').check()
  await applyAndConfirm(page)
})
