import type { Page } from '@playwright/test'

import { expect, test } from './fixtures'
import { applyAndConfirm, confirmDialog, login, reconfigure } from './helpers'

test.describe.configure({ mode: 'serial' })

// The Apply bar's risks come from the router's own checks. They show with the
// assistant off, in the strip by Apply and, once the changes are opened, in a
// list above them. This file never sets the assistant up.
const NOT_CHECKED =
  "Not checked here: rules moved up or down, changes to the interface you manage this router through, and the proxy's access lists. Confirming after Apply is what keeps you in."

/** One rule that would open the WAN if it were on, and one in lan that is on. */
async function seed(page: Page) {
  await reconfigure(page.request, (config) => {
    config.rules = [
      ...(config.rules ?? []).filter((r) => r.zone !== 'lan' && r.zone !== 'wan'),
      {
        id: 'ex-wan-in',
        enabled: false,
        zone: 'wan',
        action: 'accept',
        protocol: 'tcp',
        source: {},
        destination: { ports: ['8443'] },
        description: 'a web service',
      },
      {
        id: 'ex-lan-in',
        enabled: true,
        zone: 'lan',
        action: 'accept',
        protocol: 'any',
        source: {},
        destination: {},
        description: 'everything out',
      },
    ]
  })
}

/** The risks calls this page makes. */
function countRisks(page: Page) {
  const calls: string[] = []
  page.on('request', (req) => {
    if (req.method() === 'POST' && new URL(req.url()).pathname === '/api/v1/config/risks') {
      calls.push(req.postData() ?? '')
    }
  })
  return calls
}

test('a draft that opens the WAN shows a strip by Apply and a list above the changes', async ({
  page,
}) => {
  await login(page)
  await seed(page)
  const calls = countRisks(page)

  await page.goto('/firewall/rules#wan')
  // Nothing is a draft yet, so nothing is asked.
  await expect(page.getByRole('checkbox', { name: 'Enable ex-wan-in' })).not.toBeChecked()
  expect(calls).toHaveLength(0)
  await expect(page.locator('[data-risk-strip]')).toHaveCount(0)

  await page.getByRole('checkbox', { name: 'Enable ex-wan-in' }).check()
  const strip = page.locator('[data-risk-strip]')
  await expect(strip).toHaveText('1 risk · warning')
  expect(calls.length).toBeGreaterThan(0)

  // The changes are folded: the list is not drawn, the strip is.
  await expect(page.getByRole('region', { name: 'Checked by Ostiole' })).toHaveCount(0)
  await page.getByRole('button', { name: /^Show \d+ changes?$/ }).click()
  const list = page.locator('[data-risk-list]')
  await expect(list).toContainText('Opens the WAN')
  await expect(list).toContainText('ex-wan-in')
  await expect(list.getByRole('link', { name: 'Rule ex-wan-in' })).toHaveAttribute(
    'href',
    '/firewall/rules#wan',
  )
  await expect(list.locator('[data-not-checked]')).toHaveText(NOT_CHECKED)

  // The list comes first in the unfolded part, then the changes.
  const details = page.locator('[data-draft-details]')
  await expect(details.locator('> *').first()).toHaveAttribute('data-risk-list', '')
  // The assistant is not set up, so there is no panel and no call to the model.
  await expect(page.locator('[data-draft-explain]')).toHaveCount(0)
})

test('a second edit is read again, and a note ranks under the warning', async ({ page }) => {
  await login(page)
  const calls = countRisks(page)
  await page.goto('/firewall/rules#wan')
  await page.getByRole('checkbox', { name: 'Enable ex-wan-in' }).check()
  await expect(page.locator('[data-risk-strip]')).toHaveText('1 risk · warning')
  const before = calls.length

  await page.goto('/firewall/rules#lan')
  await page.getByRole('checkbox', { name: 'Enable ex-lan-in' }).uncheck()
  await expect(page.locator('[data-risk-strip]')).toHaveText('2 risks · warning')
  expect(calls.length).toBeGreaterThan(before)

  await page.getByRole('button', { name: /^Show \d+ changes?$/ }).click()
  const rows = page.locator('[data-risk]')
  await expect(rows).toHaveCount(2)
  await expect(rows.first()).toContainText('Opens the WAN')
  await expect(rows.last()).toContainText('Closes')
  await expect(rows.last()).toContainText('ex-lan-in')
})

test('a rule removed in the draft is named by the sentence, with no link and no second name', async ({
  page,
}) => {
  await login(page)
  await page.goto('/firewall/rules#lan')
  const row = page.getByRole('row').filter({ hasText: 'everything out' })
  await row.getByRole('button', { name: 'Delete' }).click()
  await confirmDialog(page)
  await expect(page.locator('[data-risk-strip]')).toHaveText('1 risk · note')

  await page.getByRole('button', { name: /^Show \d+ changes?$/ }).click()
  const item = page.locator('[data-risk]')
  await expect(item).toContainText('ex-lan-in')
  await expect(item.getByRole('link')).toHaveCount(0)
})

test('a failed check says so on the folded bar, and the list can still be opened', async ({
  page,
}) => {
  await login(page)
  await page.route('**/api/v1/config/risks', (route) =>
    route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"down"}' }),
  )
  await page.goto('/firewall/rules#wan')
  await page.getByRole('checkbox', { name: 'Enable ex-wan-in' }).check()
  await expect(page.locator('[data-risk-strip]')).toHaveText('Risks not checked')
  await expect(page.locator('[data-risk-list]')).toHaveCount(0)
  await page.getByRole('button', { name: /^Show \d+ changes?$/ }).click()
  await expect(page.locator('[data-risk-list]').getByRole('alert')).toContainText(
    'The risks could not be read.',
  )
  await page.unroute('**/api/v1/config/risks')
  await page.getByRole('checkbox', { name: 'Enable ex-wan-in' }).uncheck()
  await expect(page.locator('[data-risk-strip]')).toHaveCount(0)
})

test('an apply that waits for its confirm asks for no risks, and nothing is left after it', async ({
  page,
}) => {
  await login(page)
  const calls = countRisks(page)
  await page.goto('/firewall/rules#wan')
  await page.getByRole('checkbox', { name: 'Enable ex-wan-in' }).check()
  await expect(page.locator('[data-risk-strip]')).toHaveText('1 risk · warning')
  // Settle the read of the last edit, then count from here.
  await page.waitForTimeout(800)
  const before = calls.length

  await page.getByRole('button', { name: /Apply with \d+s confirmation/ }).click()
  await expect(page.getByRole('status')).toContainText('awaiting confirmation')
  await expect(page.locator('[data-risk-strip]')).toHaveCount(0)
  await expect(page.locator('[data-risk-list]')).toHaveCount(0)
  await page.waitForTimeout(800)
  expect(calls.length).toBe(before)

  await page.getByRole('status').getByRole('button', { name: 'Confirm' }).click()
  await expect(page.getByRole('status')).toContainText('Confirmed and saved')
  await expect(page.getByRole('status')).toHaveCount(0, { timeout: 10_000 })
  await expect(page.getByText('Unapplied changes.')).toHaveCount(0)
  await page.waitForTimeout(800)
  expect(calls.length).toBe(before)
  await expect(page.locator('[data-risk-strip]')).toHaveCount(0)
})

test('switching the opened rule off again is a note, and Apply goes through', async ({ page }) => {
  await login(page)
  await page.goto('/firewall/rules#wan')
  await page.getByRole('checkbox', { name: 'Enable ex-wan-in' }).uncheck()
  // Switching the open rule off again closes what the first test opened.
  await expect(page.locator('[data-risk-strip]')).toHaveText('1 risk · note')
  await applyAndConfirm(page)
})
