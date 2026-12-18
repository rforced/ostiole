import { expect, test } from './fixtures'
import { login, reconfigure, shot } from './helpers'

// The LAN, which the seed makes static, carries the machine's own DHCP
// default route, and the WAN a DHCP default route of its own: ci.yml's
// Browser job adds it, and a local run's network namespace has to as well.
test('a default route the kernel already has is offered as a gateway', async ({ page }) => {
  await login(page)
  // The seed watches its WAN through a gateway, which would cover the
  // WAN's route. Without it, the route is the kernel's alone.
  let lan = ''
  let wan = ''
  await reconfigure(page.request, (config) => {
    lan = config.interfaces?.find((i) => i.zone === 'lan')?.name ?? ''
    wan = config.gateways?.[0]?.interface ?? ''
    config.gateways = []
  })
  expect(lan && wan).toBeTruthy()
  await page.goto('/routing')
  const gateways = page.getByRole('region', { name: 'Gateways', exact: true }).getByRole('table')
  const detected = page
    .getByRole('region', { name: 'Detected Routes', exact: true })
    .getByRole('table')

  // A gateway with no address follows only a family its link learns, so the
  // LAN's DHCP route is not offered, and says why.
  const rowOf = (link: string) =>
    detected.getByRole('row').filter({
      has: page.locator('td[data-label="Interface"]', { hasText: new RegExp(`^${link}$`) }),
    })
  const lanRow = rowOf(lan)
  await expect(lanRow).toContainText(`${lan} learns no IPv4 routes`)
  await expect(lanRow.getByRole('button', { name: /^Add as/ })).toHaveCount(0)

  const adopt = rowOf(wan).getByRole('button', { name: /^Add as/ })
  const name = (await adopt.innerText()).replace('Add as ', '').trim()
  await page.screenshot({ path: shot('73-detected-gateway'), fullPage: true })
  await adopt.click()

  // It lands in the draft, and the route stops being offered because the
  // new gateway now claims it.
  const row = gateways.getByRole('row').filter({ hasText: name })
  await expect(row).toBeVisible()
  await expect(detected.getByRole('button', { name: `Add as ${name}` })).toHaveCount(0)
  await expect(detected.getByText(name).first()).toBeVisible()

  // Adopted from DHCP, so no address is pinned: the next lease would
  // otherwise break it.
  await row.getByRole('button', { name: 'Edit' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByLabel('Gateway address')).toHaveValue('')
  await dialog.getByRole('button', { name: 'Cancel' }).click()

  await page.getByRole('button', { name: 'Discard' }).click()
  await expect(page.getByText('Unapplied changes.')).toHaveCount(0)
})
