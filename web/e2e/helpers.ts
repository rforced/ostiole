import { execFileSync } from 'node:child_process'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { expect, type APIRequestContext, type Cookie, type Page } from '@playwright/test'

import type { Config } from '../src/lib/types.gen'

export const PASSWORD = 'correct horse battery'
export const shot = (name: string) => `e2e/screenshots/${name}.png`

/**
 * Makes a setup code in a server's configuration directory, the way an admin
 * does on the router, and returns it. The binary is serve.sh's: OSTIOLE_BIN,
 * which is relative to web/, or bin/ostiole.
 */
export function setupCode(dir: string) {
  const web = fileURLToPath(new URL('..', import.meta.url))
  const bin = resolve(web, process.env.OSTIOLE_BIN ?? '../bin/ostiole')
  const out = execFileSync(bin, ['--config-dir', dir, 'setup-code'], {
    encoding: 'utf8',
  })
  const code = /^setup code: ([0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})$/m.exec(out)?.[1]
  if (!code) throw new Error('ostiole setup-code printed no setup code')
  return code
}

let cachedAdminSession: Cookie[] | null = null

/**
 * Signs in as the admin global-setup.ts created, reusing a valid session
 * cookie within the same worker/server to avoid repeated 64 MiB Argon2id
 * hashes on every test. The UI sign-in flow itself is covered directly by
 * 01-first-run, 04-system, 36-mfa and 37-account.
 */
export async function login(page: Page) {
  if (cachedAdminSession) {
    await page.context().addCookies(cachedAdminSession)
    const me = await page.request.get('/api/v1/auth/me')
    if (me.ok()) {
      const body = (await me.json()) as { username?: string }
      if (body.username === 'admin') {
        await page.goto('/')
        await expect(page).toHaveURL(/\/$/)
        return
      }
    }
    cachedAdminSession = null
    await page.context().clearCookies()
  }
  const res = await page.request.post('/api/v1/auth/login', {
    data: { username: 'admin', password: PASSWORD },
    headers: { 'X-Requested-With': 'ostiole' },
  })
  expect(res.ok(), await res.text()).toBe(true)
  cachedAdminSession = await page.context().cookies()
  await page.goto('/')
  await expect(page).toHaveURL(/\/$/)
}

/** The first step of the sign-in page: the password is asked after it. */
export async function enterUsername(page: Page, username: string) {
  await page.getByLabel('Username').fill(username)
  await page.getByRole('button', { name: 'Continue' }).click()
}

/** Signs out from the account menu at the foot of the sidebar. */
export async function signOut(page: Page) {
  await page.getByRole('button', { name: 'Account menu' }).click()
  await page.getByRole('menuitem', { name: 'Sign out' }).click()
  await expect(page.getByLabel('Username')).toBeVisible()
}

/**
 * Opens pages from the sidebar, in order: `sidebar(page, 'Firewall', 'Aliases')`
 * from anywhere, or just `sidebar(page, 'Aliases')` when the section is already
 * open. Navigating in-app keeps the draft that a `page.goto()` would discard.
 * The labels are the sidebar's, outermost first.
 */
export async function sidebar(page: Page, ...pages: string[]) {
  let scope = page.getByRole('navigation', { name: 'Main' })
  for (const name of pages) {
    const section = scope.getByRole('button', { name, exact: true })
    const link = scope.getByRole('link', { name, exact: true })
    await section.or(link).first().waitFor()
    if (await section.count()) {
      // A second click would close the section again. Its pages are looked
      // for in its own list: with System open, Services is a page there too.
      if ((await section.getAttribute('aria-expanded')) !== 'true') await section.click()
      scope = page.locator(`#${await section.getAttribute('aria-controls')}`)
    } else await link.click()
  }
}

/**
 * Opens the folded groups of system rules on Firewall › Rules. The page
 * keeps what is open per browser, so a group already open stays open.
 */
export async function showSystemRules(page: Page) {
  const summary = page.getByRole('button', {
    name: /system rules? (before|after) yours/,
  })
  await expect(summary.first()).toBeVisible()
  for (const button of await summary.all()) {
    if ((await button.getAttribute('aria-expanded')) === 'false') await button.click()
  }
}

/** Applies the draft from the apply bar and confirms it. */
export async function applyAndConfirm(page: Page) {
  await page.getByRole('button', { name: /Apply with \d+s confirmation/ }).click()
  const pending = page.getByRole('status')
  await expect(pending).toContainText('awaiting confirmation')
  await pending.getByRole('button', { name: 'Confirm' }).click()
  await expect(page.locator('[role="status"][data-settled="true"]')).toContainText(
    'Confirmed and saved',
    { timeout: 10_000 },
  )
}

/** Reads a JSON API reply as T, the shape the Go side documents for that path. */
export async function getJSON<T>(api: APIRequestContext, path: string) {
  const res = await api.get(path)
  return (await res.json()) as T
}

/** The configuration the router has saved. */
export const savedConfig = (api: APIRequestContext) => getJSON<Config>(api, '/api/v1/config')

/**
 * The saved configuration and its revision, which an apply sends back as
 * baseRevision. The API context is signed in.
 */
export async function readConfig(api: APIRequestContext) {
  const res = await api.get('/api/v1/config')
  expect(res.ok(), await res.text()).toBe(true)
  const baseRevision = (res.headers().etag ?? '').replace(/^(W\/)?"|"$/g, '')
  const config = (await res.json()) as Config
  return { config, baseRevision }
}

/**
 * Changes the running configuration through the API, applied and
 * confirmed, for what a file needs in place before its pages are opened.
 * The API context is signed in: page.request after login(), or a context
 * of its own. The change edits the configuration in place.
 */
export async function reconfigure(api: APIRequestContext, change: (config: Config) => void) {
  const headers = { 'X-Requested-With': 'ostiole' }
  const { config, baseRevision } = await readConfig(api)
  change(config)
  const applied = await api.post('/api/v1/apply', {
    data: { config, confirmTimeoutSeconds: 60, baseRevision },
    headers,
  })
  expect(applied.ok(), await applied.text()).toBe(true)
  const confirmed = await api.post('/api/v1/apply/confirm', { headers })
  expect(confirmed.ok(), await confirmed.text()).toBe(true)
}

/**
 * Answers the shared confirmation dialog that every delete and other
 * destructive action opens. Types the name back when the dialog asks for
 * one, then presses the button that says yes.
 */
export async function confirmDialog(
  page: Page,
  { typed = '', confirm = 'Delete' }: { typed?: string; confirm?: string } = {},
) {
  const dialog = page.getByRole('dialog')
  await expect(dialog).toBeVisible()
  if (typed) await dialog.getByLabel(`Type ${typed} to confirm`).fill(typed)
  await dialog.getByRole('button', { name: confirm, exact: true }).click()
  await expect(dialog).toHaveCount(0)
}
