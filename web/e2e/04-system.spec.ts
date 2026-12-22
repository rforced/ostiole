import { expect, test } from './fixtures'
import {
  PASSWORD,
  applyAndConfirm,
  confirmDialog,
  enterUsername,
  getJSON,
  login,
  shot,
  sidebar,
  signOut,
} from './helpers'

test.describe.configure({ mode: 'serial' })

test('system settings, ruleset view, and rollback via revisions', async ({ page }) => {
  await login(page)
  await page.goto('/system')
  await expect(page).toHaveURL(/\/system\/general$/)
  await expect(page.getByRole('heading', { name: 'General', exact: true, level: 1 })).toBeVisible()
  // Every router starts in UTC.
  await expect(page.getByLabel('Timezone')).toHaveValue('UTC')
  // The firewall log's settings live on its own page now.
  await expect(page.getByLabel('Firewall log entries')).toHaveCount(0)
  await expect(page.getByText('Log dropped packets')).toHaveCount(0)

  await page.getByLabel('Hostname').fill('edge2')
  await expect(page.getByText('Unapplied changes.')).toBeVisible()
  await page.screenshot({ path: shot('30-system'), fullPage: true })
  // The draft renders on its own page; moving in-app keeps it.
  await sidebar(page, 'Diagnostics', 'Ruleset')
  await page.getByRole('button', { name: 'Render the draft' }).click()
  await expect(page.getByLabel('draft ruleset')).toContainText('table inet ostiole')
  await applyAndConfirm(page)

  // Roll back to the previous revision through the draft.
  await page.goto('/system/configuration')
  const rows = page
    .getByRole('row')
    .filter({ has: page.getByRole('button', { name: 'Load into draft' }) })
  await expect(rows.first()).toBeVisible()
  await rows.first().getByRole('button', { name: 'Load into draft' }).click()
  await expect(page.getByRole('status')).toContainText('is now the draft')
  await sidebar(page, 'General')
  await expect(page.getByLabel('Hostname')).toHaveValue('edge')
  await expect(page.getByText('Unapplied changes.')).toBeVisible()
  await page.getByRole('button', { name: 'Discard' }).click()
  await expect(page.getByLabel('Hostname')).toHaveValue('edge2')

  await sidebar(page, 'Diagnostics', 'Ruleset')
  await page.getByRole('button', { name: 'Show confirmed ruleset' }).click()
  await expect(page.getByLabel('confirmed ruleset')).toContainText('anti-lockout:lan')
})

// The e2e server is not root, so it keeps no firewall or DNS log: once on,
// the files have nothing to hold. Clear every log asks first, and says
// what goes and what stays.
test('the logs are written to files once switched on, and cleared', async ({ page }) => {
  await login(page)
  await page.goto('/system/general')
  const logs = page.getByRole('region', { name: 'Logs', exact: true })
  const files = logs.getByRole('group', { name: 'Files' })
  await expect(files.getByLabel('Write every')).toHaveCount(0)
  await files.getByLabel('Write logs to files').check()
  await expect(files.getByLabel('Write every')).toHaveValue('5')
  await files.getByLabel('Write every').selectOption('15')
  await applyAndConfirm(page)
  await expect(files).toContainText('Not written yet.')
  await page.screenshot({ path: shot('31-log-files'), fullPage: true })

  await logs.getByRole('button', { name: 'Clear every log' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('Clear every log?')
  await expect(dialog).toContainText('Traffic per device')
  await expect(dialog).toContainText('Traffic per interface')
  await expect(dialog).toContainText(
    'Each is emptied, and its files are deleted. The journal is kept, and the audit log keeps who cleared them.',
  )
  const cleared = page.waitForResponse(
    (r) => r.url().endsWith('/api/v1/system/logs') && r.request().method() === 'DELETE',
  )
  await confirmDialog(page, { confirm: 'Clear every log' })
  expect((await cleared).status()).toBe(200)
  await expect(page.getByText('Every log is cleared.')).toBeVisible()
})

test('change password and sign in with it', async ({ page }) => {
  await login(page)
  await page.goto('/account')
  await page.getByLabel('Current password').fill('nope nope nope')
  await page.getByLabel('New password', { exact: true }).fill('a completely new one')
  await page.getByLabel('Repeat new password').fill('a completely new one')
  await page.getByRole('button', { name: 'Change password' }).click()
  await expect(page.getByRole('alert')).toContainText('Current password is wrong')

  await page.getByLabel('Current password').fill(PASSWORD)
  await page.getByLabel('New password', { exact: true }).fill('a completely new one')
  await page.getByLabel('Repeat new password').fill('a completely new one')
  await page.getByRole('button', { name: 'Change password' }).click()
  await expect(page.getByText('Password changed.')).toBeVisible()

  // The session survived the change.
  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'Dashboard', level: 1 })).toBeVisible()

  await signOut(page)
  await enterUsername(page, 'admin')
  await page.getByLabel('Password', { exact: true }).fill('a completely new one')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page).toHaveURL(/\/$/)

  // Restore the shared password for any later specs.
  await page.goto('/account')
  await page.getByLabel('Current password').fill('a completely new one')
  await page.getByLabel('New password', { exact: true }).fill(PASSWORD)
  await page.getByLabel('Repeat new password').fill(PASSWORD)
  await page.getByRole('button', { name: 'Change password' }).click()
  await expect(page.getByText('Password changed.')).toBeVisible()
})

test('mint an API token and use it to scrape metrics', async ({ page, request }) => {
  await login(page)
  await page.goto('/account')
  const section = page.getByRole('region', { name: 'API Tokens' })

  await section.getByRole('button', { name: 'Add token' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Name', { exact: true }).fill('monitoring')
  await dialog.getByLabel('Role', { exact: true }).selectOption('viewer')
  await dialog.getByRole('button', { name: 'Create token' }).click()

  const shown = section.getByRole('note')
  await expect(shown).toContainText('cannot be shown again')
  const secret = (await shown.locator('code').innerText()).trim()
  expect(secret).toMatch(/^ost_/)
  await page.screenshot({ path: shot('50-tokens'), fullPage: true })
  await shown.getByRole('button', { name: 'Close' }).click()

  // The token works on its own: no cookie, no CSRF header.
  const metrics = await request.get('/metrics', {
    headers: { Authorization: `Bearer ${secret}` },
  })
  expect(metrics.status()).toBe(200)
  expect(await metrics.text()).toContain('ostiole_build_info')

  // And it is a viewer, so it cannot change anything.
  const apply = await request.post('/api/v1/apply/confirm', {
    headers: { Authorization: `Bearer ${secret}` },
  })
  expect(apply.status()).toBe(403)

  // The description of the API is public and lists the roles.
  const spec = await getJSON<{
    paths: Record<string, { post?: Record<string, string> } | undefined>
  }>(request, '/api/v1/openapi.json')
  expect(spec.paths['/api/v1/apply']?.post?.['x-required-role']).toBe('operator')

  const row = section.getByRole('row').filter({ hasText: 'monitoring' })
  await row.getByRole('button', { name: 'Delete' }).click()
  await confirmDialog(page, { typed: 'monitoring' })
  await expect(section.getByRole('row').filter({ hasText: 'monitoring' })).toHaveCount(0)
})

test('add an operator, rename it, prove what it may do, and remove it', async ({ page }) => {
  const OPERATOR_PASSWORD = 'a second account here'
  await login(page)
  await page.goto('/system/accounts')
  const section = page.getByRole('region', { name: 'Accounts' })

  // Your own row cannot be demoted or deleted, which is the only thing
  // standing between an admin and a router they can no longer manage.
  const own = section.getByRole('row').filter({ has: page.getByLabel('Role for admin') })
  await expect(own.getByLabel('Role for admin')).toBeDisabled()
  await expect(own.getByRole('button', { name: 'Delete' })).toHaveCount(0)

  await section.getByRole('button', { name: 'Add account' }).click()
  const add = page.getByRole('dialog')
  await add.getByLabel('Username').fill('opsy')
  await add.getByLabel('Password', { exact: true }).fill(OPERATOR_PASSWORD)
  await add.getByLabel('Role', { exact: true }).selectOption('operator')
  await add.getByRole('button', { name: 'Create account' }).click()
  // 'ops' is a prefix of 'opsy', so rows are matched by their exact role
  // label: a row on its way out would otherwise answer for the new one.
  const roleOf = (name: string) => page.getByLabel(`Role for ${name}`, { exact: true })
  const rowOf = (name: string) => section.getByRole('row').filter({ has: roleOf(name) })
  await expect(roleOf('opsy')).toHaveValue('operator')
  await page.screenshot({ path: shot('51-accounts'), fullPage: true })

  await rowOf('opsy').getByRole('button', { name: 'Rename' }).click()
  const rename = page.getByRole('dialog')
  await rename.getByLabel('New username').fill('ops')
  await rename.getByRole('button', { name: 'Rename' }).click()
  await expect(roleOf('opsy')).toHaveCount(0)
  await expect(roleOf('ops')).toHaveValue('operator')

  // The new account is real, and its role is the whole of what it may do:
  // an operator applies configuration but never sees this section.
  await signOut(page)
  await enterUsername(page, 'ops')
  await page.getByLabel('Password', { exact: true }).fill(OPERATOR_PASSWORD)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page).toHaveURL(/\/$/)
  await page.goto('/system/accounts')
  await expect(page.getByRole('region', { name: 'Accounts' })).toHaveCount(0)
  await page.goto('/account')
  await expect(page.getByRole('heading', { name: 'Password', exact: true })).toBeVisible()
  // What only an admin may apply is greyed out rather than refused later.
  await page.goto('/system/general')
  await expect(page.getByLabel('Web UI port', { exact: true })).toBeDisabled()
  await expect(page.getByLabel('Hostname', { exact: true })).toBeEnabled()
  await expect(page.getByRole('button', { name: 'Clear every log' })).toBeDisabled()
  await signOut(page)

  await login(page)
  await page.goto('/system/accounts')
  await rowOf('ops').getByRole('button', { name: 'Delete' }).click()
  await confirmDialog(page, { typed: 'ops' })
  await expect(roleOf('ops')).toHaveCount(0)
})

test('a viewer reads everything and changes nothing', async ({ page }) => {
  const VIEWER_PASSWORD = 'a third account here'
  await login(page)
  await page.goto('/system/accounts')
  const section = page.getByRole('region', { name: 'Accounts' })
  await section.getByRole('button', { name: 'Add account' }).click()
  const add = page.getByRole('dialog')
  await add.getByLabel('Username').fill('watcher')
  await add.getByLabel('Password', { exact: true }).fill(VIEWER_PASSWORD)
  await add.getByLabel('Role', { exact: true }).selectOption('viewer')
  await add.getByRole('button', { name: 'Create account' }).click()
  const roleOf = page.getByLabel('Role for watcher', { exact: true })
  await expect(roleOf).toHaveValue('viewer')
  await signOut(page)

  await enterUsername(page, 'watcher')
  await page.getByLabel('Password', { exact: true }).fill(VIEWER_PASSWORD)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page).toHaveURL(/\/$/)
  await expect(page.getByText('Viewer, read only')).toBeVisible()

  // Settings are there to read, and will not move.
  await page.goto('/system/general')
  await expect(page.getByLabel('Hostname', { exact: true })).toBeDisabled()
  await expect(page.getByText('Only an admin')).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Clear every log' })).toHaveCount(0)

  // Nothing to add, and a row opens to be read, with one way out.
  await page.goto('/interfaces')
  const interfaces = page.getByRole('region', { name: 'Interfaces' })
  await expect(interfaces.getByRole('button', { name: /^Add/ })).toHaveCount(0)
  await expect(interfaces.getByRole('button', { name: 'Edit' })).toHaveCount(0)
  await interfaces.getByRole('button', { name: 'View' }).first().click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByRole('button', { name: 'Save to draft' })).toBeHidden()
  await page.screenshot({ path: shot('52-viewer'), fullPage: true })
  await dialog.getByRole('button', { name: 'Close' }).last().click()
  await expect(dialog).toBeHidden()

  // What only acts is not offered: pinging reaches out from the router.
  await page.goto('/diagnostics/ping')
  await expect(page.getByRole('button', { name: 'Ping' })).toHaveCount(0)
  await expect(page.getByText('Only an operator or an admin can run these.')).toBeVisible()
  await signOut(page)

  await login(page)
  await page.goto('/system/accounts')
  await section
    .getByRole('row')
    .filter({ has: roleOf })
    .getByRole('button', { name: 'Delete' })
    .click()
  await confirmDialog(page, { typed: 'watcher' })
  await expect(roleOf).toHaveCount(0)
})

test('choose how this router patches itself, and see why some of it is refused', async ({
  page,
}) => {
  await login(page)
  await page.goto('/system/updates')

  const os = page.getByRole('region', { name: 'Operating System Updates' })
  await expect(os).toContainText('dnf')
  // The end-to-end server is not root, so the card says so rather than
  // pretending it could install anything.
  await expect(os).toContainText('root')
  await expect(os.getByRole('button', { name: 'Check now' })).toBeDisabled()

  // The defaults are what a router gets without being told: security
  // fixes, asked for nightly and installed on a Sunday.
  await expect(os.getByLabel('Automatic (Security)')).toBeChecked()
  await expect(os.getByLabel('Check schedule')).toHaveValue('0 4 * * *')
  await expect(os.getByLabel('Install schedule')).toHaveValue('30 4 * * 0')

  await os.getByLabel('Automatic (All)').check()
  await os.getByLabel('Install automatically').selectOption('0 4 * * 0')
  // A glob is a legitimate entry, and has to survive validation on apply.
  await os.getByLabel('Never upgrade').fill('kernel*, dkms')

  const ostiole = page.getByRole('region', { name: 'Ostiole Updates' })
  await ostiole.getByLabel('Manual').check()
  // A router that installs Ostiole by hand has no install to schedule;
  // it still asks what is waiting.
  await expect(ostiole.getByLabel('Install schedule')).toHaveCount(0)
  await expect(ostiole.getByLabel('Check schedule')).toHaveValue('0 4 * * *')
  await ostiole.getByLabel('Channel').selectOption('beta')

  await page.screenshot({ path: shot('31-updates'), fullPage: true })
  await applyAndConfirm(page)

  // Applied, so the daemon is working to these settings and the page
  // shows them after a reload.
  await page.reload()
  await expect(os.getByLabel('Automatic (All)')).toBeChecked()
  await expect(os.getByLabel('Check schedule')).toHaveValue('0 4 * * *')
  await expect(os.getByLabel('Install schedule')).toHaveValue('0 4 * * 0')
  await expect(os.getByLabel('Never upgrade')).toHaveValue('kernel*, dkms')
  await expect(ostiole.getByLabel('Manual')).toBeChecked()
  await expect(ostiole.getByLabel('Channel')).toHaveValue('beta')

  // All four update crons are on the page that says what the router does
  // by itself, and the one the manual mode turned off says so.
  await page.goto('/system/crons')
  const system = page.getByRole('region', { name: "Ostiole's Cron Jobs" })
  const row = (text: string) => system.getByRole('row').filter({ hasText: text })
  await expect(row('Check for system updates')).toContainText('0 4 * * *')
  await expect(row('Install system updates')).toContainText('0 4 * * 0')
  await expect(row('Check for new Ostiole releases')).toContainText('0 4 * * *')
  await expect(row('Install configured Ostiole release')).toContainText('never')
})

// The pages report what is underneath Ostiole. From a daemon that is not
// root they report the same and offer nothing it could not do.
test('the host and its leftover rules are reported, and nothing changes without root', async ({
  page,
}) => {
  await login(page)
  await page.goto('/system/host')
  const router = page.getByRole('region', { name: 'This Router' })
  for (const fact of ['Distribution', 'Package manager', 'Kernel', 'Addresses']) {
    await expect(router.getByRole('term').filter({ hasText: fact })).toBeVisible()
  }
  await expect(router).toContainText(
    'This daemon is not running as root, so it reports what it found and changes nothing.',
  )
  await expect(router.getByRole('button', { name: 'Remove' })).toHaveCount(0)
  await page.screenshot({ path: shot('43-operating-system'), fullPage: true })

  // The stand-in nft reports an iptables nat table beside Ostiole's own.
  await sidebar(page, 'Diagnostics', 'Ruleset')
  const leftovers = page.getByRole('region', { name: 'Leftover Rules' })
  await expect(leftovers.getByRole('row').filter({ hasText: 'ip nat' })).toContainText(
    'POSTROUTING',
  )
  await expect(leftovers.getByRole('row').filter({ hasText: 'inet ostiole' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: /^Clear/ })).toHaveCount(0)
})

test('the services are listed, and nothing restarts without root', async ({ page }) => {
  await login(page)
  await page.getByRole('link', { name: 'Restart under System › Services' }).click()
  await expect(page).toHaveURL(/\/system\/services$/)
  const services = page.getByRole('region', { name: 'Services' })
  for (const name of ['Ostiole', 'DHCP and DNS', 'Network']) {
    await expect(services.getByRole('row').filter({ hasText: name }).first()).toBeVisible()
  }
  await expect(services).toContainText(
    'This daemon is not running as root, so it cannot restart services.',
  )
  await expect(services.getByRole('button', { name: /^(Restart|Start)$/ })).toHaveCount(0)
  await page.screenshot({ path: shot('44-system-services'), fullPage: true })
  const refused = await page.request.post('/api/v1/system/services/ostiole.service/restart', {
    headers: { 'X-Requested-With': 'ostiole' },
  })
  expect(refused.status()).toBe(503)
})
