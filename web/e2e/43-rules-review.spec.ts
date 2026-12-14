import type { Page } from '@playwright/test'

import { expect, test } from './fixtures'
import { confirmDialog, login, reconfigure } from './helpers'

test.describe.configure({ mode: 'serial' })

/** Seeds an earlier broad accept rule in lan that shadows a later drop rule. */
async function seedShadowedPair(page: Page) {
  await reconfigure(page.request, (config) => {
    config.rules = [
      ...(config.rules ?? []).filter((r) => r.zone !== 'lan'),
      {
        id: 'rev-allow-all',
        enabled: true,
        zone: 'lan',
        action: 'accept',
        protocol: 'any',
        source: {},
        destination: {},
        description: 'Allow all LAN traffic',
      },
      {
        id: 'rev-drop-web',
        enabled: true,
        zone: 'lan',
        action: 'drop',
        protocol: 'tcp',
        source: {},
        destination: { addresses: ['198.51.100.80'], ports: ['443'] },
        description: 'Block example web host',
      },
    ]
  })
}

test('finds a shadowed pair in Rule Review and removes the shadowed rule in the draft', async ({
  page,
}) => {
  await login(page)
  await seedShadowedPair(page)

  await page.goto('/firewall/rules#lan')
  const review = page.locator('[data-rules-review]')
  await expect(review).toBeVisible()

  const shadowedRow = review.locator(
    '[data-review-finding][data-code="shadowed"][data-reason="overridden"]',
  )
  await expect(shadowedRow).toBeVisible()
  await expect(shadowedRow).toContainText('Rule rev-drop-web is never reached')
  await expect(shadowedRow).toContainText('rev-allow-all')
  await expect(shadowedRow.getByRole('button', { name: 'Move above rev-allow-all' })).toBeVisible()

  // Remove the shadowed rule via the review's Remove button and shared confirm dialog.
  await shadowedRow.getByRole('button', { name: 'Remove' }).click()
  await confirmDialog(page)

  // The rule leaves the draft and the review refreshes without the shadowed finding.
  await expect(page.getByText('Unapplied changes.')).toBeVisible()
  await expect(page.getByText('Block example web host')).toHaveCount(0)
  await expect(review.locator('[data-review-finding][data-code="shadowed"]')).toHaveCount(0)
})

test('moves an overridden drop rule above the accept rule in the draft', async ({ page }) => {
  await login(page)
  await seedShadowedPair(page)

  await page.goto('/firewall/rules#lan')
  const review = page.locator('[data-rules-review]')
  const shadowedRow = review.locator(
    '[data-review-finding][data-code="shadowed"][data-reason="overridden"]',
  )
  await expect(shadowedRow).toBeVisible()

  await shadowedRow.getByRole('button', { name: 'Move above rev-allow-all' }).click()

  // Moving the drop above the accept clears the shadowed finding in the refreshed review.
  await expect(page.getByText('Unapplied changes.')).toBeVisible()
  await expect(review.locator('[data-review-finding][data-code="shadowed"]')).toHaveCount(0)
})
