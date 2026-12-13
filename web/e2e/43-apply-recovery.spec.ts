import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { expect, test } from './fixtures'
import { login } from './helpers'

test('watcher undoes an unfinished apply from a dead process and warns on the dashboard', async ({
  page,
  server,
}) => {
  test.setTimeout(45_000)
  await login(page)
  await expect(page.getByRole('heading', { name: 'Dashboard', level: 1 })).toBeVisible()

  const boot = readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim()
  const record = {
    id: 'e2e-apply-recovery',
    pid: process.pid,
    boot,
    since: new Date().toISOString(),
    config: 'unconfirmed',
    network: null,
    services: null,
    shaping: null,
  }
  const tmp = join(server.dir, 'pending.json.tmp')
  const pending = join(server.dir, 'pending.json')
  writeFileSync(tmp, JSON.stringify(record))
  renameSync(tmp, pending)

  const warnings = page.getByRole('region', { name: 'Warnings' })
  await expect(warnings.getByText('An unconfirmed apply was undone')).toBeVisible({
    timeout: 30_000,
  })
  expect(existsSync(pending)).toBe(false)
})
