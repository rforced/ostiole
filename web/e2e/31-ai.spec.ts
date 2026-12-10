import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server } from 'node:http'

import type { Page } from '@playwright/test'

import { expect, test } from './fixtures'
import {
  applyAndConfirm,
  confirmDialog,
  enterUsername,
  login,
  reconfigure,
  savedConfig,
} from './helpers'

test.describe.configure({ mode: 'serial' })

// A stand-in for DeepInfra, where serve.sh points the assistant. It lists a few
// models, knows one key, and answers a question the way a model would: with
// the stand-ins the router sent it, which it reads out of the text.
const PORT = 18098
const KEY = 'e2e-fixture-key'
const MODEL = 'deepseek-ai/DeepSeek-V4.1-Flash-1017'
const OTHER = 'acme/model-b'

let standIn: Server | undefined
const asked: string[] = []
let chats: { auth: string; body: string }[] = []
let mode: 'ok' | 'unknown' = 'ok'

const catalog = [
  entry(MODEL, { in: 0.00002, out: 0.00006, tags: ['structured-output', 'reasoning'] }),
  entry(OTHER, { in: 0.0001, out: 0.00035, tags: ['structured-output'] }),
  entry('acme/keeps-prompts', { zdr: false }),
  entry('anthropic/claude-x', {}),
  entry('acme/no-schema', { tags: [] }),
]

function entry(
  name: string,
  { zdr = true, tags = ['structured-output'], in: pin = 0.00001, out: pout = 0.00002 } = {},
) {
  return {
    model_name: name,
    type: 'text-generation',
    tags,
    zdr,
    deprecated: null,
    private: 0,
    max_tokens: 128000,
    pricing: { cents_per_input_token: pin, cents_per_output_token: pout },
  }
}

const readBody = (req: IncomingMessage) =>
  new Promise<string>((resolve) => {
    let body = ''
    req.on('data', (chunk: Buffer) => (body += chunk.toString()))
    req.on('end', () => resolve(body))
  })

/**
 * The reply for the text the router sent: allow the zone and the alias the
 * question names, after the first rule of that zone. Everything it names is a
 * stand-in it found in the text. In 'unknown' mode it names one that is not.
 */
function answer(user: string) {
  const asking = user.slice(user.lastIndexOf('Request:'))
  const zone = /ZONE_\d+/.exec(asking)?.[0] ?? 'ZONE_1'
  const alias = /ALIAS_\d+/.exec(asking)?.[0] ?? 'ALIAS_1'
  const first = new RegExp(`^(RULE_\\d+): ${zone},`, 'm').exec(user)?.[1] ?? ''
  const endpoint = {
    addresses: [],
    alias: null,
    ports: [],
    portAlias: null,
    self: false,
    notAddresses: false,
    notPorts: false,
  }
  const rule = {
    zone: mode === 'unknown' ? 'ZONE_99' : zone,
    destZone: null,
    action: 'accept',
    protocol: 'tcp',
    source: endpoint,
    destination: { ...endpoint, alias, ports: ['631'] },
    schedule: null,
    log: false,
    description: 'Printing from lan',
    placeAfter: first,
  }
  return {
    items: [{ kind: 'rule', alias: null, rule, portForward: null, outboundRule: null }],
    warnings: [],
    explanation: 'Lets the zone reach the alias on 631.',
  }
}

test.beforeAll(async () => {
  const server = createServer((req, res) => {
    void (async () => {
      const path = new URL(req.url ?? '', `http://127.0.0.1:${PORT}`).pathname
      const body = await readBody(req)
      asked.push(path)
      const json = (status: number, payload: unknown) => {
        res.writeHead(status, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      const authorised = req.headers.authorization === `Bearer ${KEY}`
      if (path === '/models/list') return json(200, catalog)
      if (path === '/v1/me') return authorised ? json(200, { id: 'acct' }) : json(401, {})
      if (path === '/v1/openai/chat/completions') {
        chats.push({ auth: req.headers.authorization ?? '', body })
        if (!authorised) return json(401, {})
        const messages = (JSON.parse(body) as { messages: { role: string; content: string }[] })
          .messages
        const user = messages.find((m) => m.role === 'user')?.content ?? ''
        return json(200, {
          choices: [{ message: { content: JSON.stringify(answer(user)) }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 1234, completion_tokens: 56 },
        })
      }
      return json(404, {})
    })()
  })
  standIn = server
  await new Promise<void>((resolve) => server.listen(PORT, '127.0.0.1', resolve))
})

test.afterAll(() => standIn?.close())

test.beforeEach(() => {
  mode = 'ok'
})

const OPERATOR = { username: 'sam', password: 'an operator for the assistant' }
const headers = { 'X-Requested-With': 'ostiole' }

/** The card on System › General, read after its first answer. */
async function openCard(page: Page) {
  await page.goto('/system/general')
  const card = page.getByRole('region', { name: 'AI assistant' })
  await expect(card).toBeVisible()
  await expect(card.getByText('Reading…')).toHaveCount(0)
  return card
}

/** A router with an alias and two rules in lan that the question can lean on. */
async function seedRules(page: Page) {
  await reconfigure(page.request, (config) => {
    config.aliases = [{ name: 'payroll_servers', type: 'hosts', entries: ['192.0.2.20'] }]
    config.rules = [
      ...(config.rules ?? []).filter((r) => r.zone !== 'lan'),
      {
        id: 'ai-first',
        enabled: true,
        zone: 'lan',
        action: 'accept',
        protocol: 'any',
        source: {},
        destination: {},
        description: 'first',
      },
      {
        id: 'ai-second',
        enabled: true,
        zone: 'lan',
        action: 'accept',
        protocol: 'any',
        source: {},
        destination: {},
        description: 'second',
      },
    ]
  })
}

const QUESTION = 'let lan reach payroll_servers on 631'

async function readSettings(page: Page) {
  const reply = await page.request.get('/api/v1/ai/settings')
  return (await reply.json()) as { enabled: boolean; keySet?: boolean }
}

async function askForPrinting(page: Page) {
  await page.getByRole('button', { name: 'Ask AI' }).click()
  const dialog = page.getByRole('dialog', { name: 'Ask AI' })
  await dialog.getByLabel('Question').fill(QUESTION)
  return dialog
}

test('opening the card and the pages reaches nothing, and the button waits for the assistant', async ({
  page,
}) => {
  await login(page)
  const card = await openCard(page)
  await expect(card.getByLabel('Model', { exact: true })).toBeDisabled()
  await expect(card.getByRole('button', { name: 'Load models' })).toBeDisabled()
  await expect(card.getByRole('switch', { name: 'AI assistant enabled' })).toBeDisabled()

  await page.goto('/firewall/rules')
  await expect(page.getByRole('button', { name: 'Add rule' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Ask AI' })).toHaveCount(0)
  expect(asked).toEqual([])
})

test('save a key, load the models, and turn it on', async ({ page }) => {
  await login(page)
  const card = await openCard(page)

  // A key saved while the feature is off is kept unchecked.
  await card.getByLabel('DeepInfra key').fill(KEY)
  await card.getByRole('button', { name: 'Save', exact: true }).click()
  await expect(card.getByLabel('DeepInfra key')).toHaveAttribute('readonly', '')
  await expect(card.getByLabel('DeepInfra key')).not.toHaveValue(KEY)
  await expect(card.getByRole('button', { name: 'Replace' })).toBeVisible()
  expect(asked).toEqual([])

  await card.getByRole('button', { name: 'Test key' }).click()
  await expect(card.getByRole('status')).toBeVisible()
  await expect(card.getByRole('alert')).toHaveCount(0)
  expect(asked).toEqual(['/v1/me'])

  // The list is fetched on request, and only what a router may use is offered.
  await card.getByRole('button', { name: 'Load models' }).click()
  const picker = card.getByLabel('Model', { exact: true })
  await expect(picker.locator('option')).toHaveCount(2)
  const offered = await picker
    .locator('option')
    .evaluateAll((os) => os.map((o) => (o as HTMLOptionElement).value).sort())
  expect(offered).toEqual([MODEL, OTHER].sort())
  await expect(picker).toHaveValue(MODEL)
  expect(asked).toContain('/models/list')

  await card.getByRole('switch', { name: 'AI assistant enabled' }).check()
  await expect(card.getByRole('switch', { name: 'AI assistant enabled' })).toBeChecked()
  await expect(card.getByLabel('DeepInfra key')).not.toHaveValue(KEY)
  // The key is in no answer the router gives.
  const settings = await page.request.get('/api/v1/ai/settings')
  expect(await settings.text()).not.toContain(KEY)
  expect(await readSettings(page)).toMatchObject({ enabled: true, keySet: true })
})

test('ask, read what is sent, review the rule and find it where the reply put it', async ({
  page,
}) => {
  await login(page)
  await seedRules(page)
  await page.goto('/firewall/rules')
  chats = []
  const dialog = await askForPrinting(page)

  // The preview is there when asked for, and holds no name or address of ours.
  await expect(dialog.locator('#ai-preview')).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Show what will be sent' }).click()
  const sent = (await dialog.locator('#ai-preview').textContent()) ?? ''
  expect(sent).toContain('ZONE_')
  expect(sent).toContain('ALIAS_')
  expect(sent).not.toContain('payroll')
  expect(sent).not.toContain('192.0.2.20')

  await dialog.getByRole('button', { name: 'Ask', exact: true }).click()
  await expect(dialog.getByRole('button', { name: 'Review and add' })).toHaveCount(1)
  await expect(dialog.getByRole('listitem')).toContainText('@payroll_servers')

  // What went out holds none of it either, and carries the saved key.
  expect(chats).toHaveLength(1)
  const out = chats[0]
  expect(out?.auth).toBe(`Bearer ${KEY}`)
  expect(out?.body).not.toContain('payroll')
  expect(out?.body).not.toContain('192.0.2.20')

  await dialog.getByRole('button', { name: 'Review and add' }).click()
  const editor = page.getByRole('dialog', { name: 'Add rule in lan' })
  await expect(page.getByRole('dialog', { name: 'Ask AI' })).toHaveCount(0)
  await expect(editor.getByLabel('Description')).toHaveValue('Printing from lan')
  await expect(editor.getByLabel('Alias', { exact: true })).toHaveValue('payroll_servers')
  await editor.getByRole('button', { name: 'Save to draft' }).click()

  const back = page.getByRole('dialog', { name: 'Ask AI' })
  await expect(back.getByRole('listitem')).toHaveCount(1)
  await expect(back.getByRole('button', { name: 'Review and add' })).toHaveCount(0)
  await back.getByRole('button', { name: 'Close', exact: true }).last().click()

  await applyAndConfirm(page)
  const names = ((await savedConfig(page.request)).rules ?? []).map((r) => r.description)
  const at = names.indexOf('Printing from lan')
  expect(at).toBeGreaterThan(-1)
  expect(names[at - 1]).toBe('first')
  expect(names[at + 1]).toBe('second')

  // The same button is on NAT and Aliases.
  await page.goto('/firewall/nat')
  await expect(page.getByRole('button', { name: 'Ask AI' })).toBeVisible()
  await page.goto('/firewall/aliases')
  await expect(page.getByRole('button', { name: 'Ask AI' })).toBeVisible()
})

test('a word the assistant does not know is withheld, and listed here and nowhere else', async ({
  page,
}) => {
  await login(page)
  await seedRules(page)
  await page.goto('/firewall/rules')
  chats = []
  const dialog = await askForPrinting(page)
  await dialog.getByLabel('Question').fill(`${QUESTION} for zorblax`)

  await dialog.getByRole('button', { name: 'Show what will be sent' }).click()
  await expect(dialog.locator('#ai-preview')).toContainText('NAME_')
  expect((await dialog.locator('#ai-preview').textContent()) ?? '').not.toContain('zorblax')
  const listed = dialog.locator('span.font-mono', { hasText: /^zorblax \(NAME_\d+\)$/ })
  await expect(listed).toHaveCount(1)

  await dialog.getByRole('button', { name: 'Ask', exact: true }).click()
  await expect(dialog.getByRole('button', { name: 'Review and add' })).toHaveCount(1)
  await expect(listed).toHaveCount(1)
  expect(chats).toHaveLength(1)
  expect(chats[0]?.body).not.toContain('zorblax')
})

test('a reply that names something that is not there is refused', async ({ page }) => {
  await login(page)
  await page.goto('/firewall/rules')
  mode = 'unknown'
  const dialog = await askForPrinting(page)
  await dialog.getByRole('button', { name: 'Ask', exact: true }).click()
  await expect(dialog.getByRole('alert')).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Review and add' })).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Ask again' }).click()
  await expect(dialog.getByLabel('Question')).toHaveValue(QUESTION)
})

test('an operator can ask and cannot see the settings', async ({ page, browser, baseURL }) => {
  await login(page)
  const created = await page.request.post('/api/v1/users', {
    data: { ...OPERATOR, role: 'operator' },
    headers,
  })
  expect(created.ok(), await created.text()).toBe(true)

  const context = await browser.newContext({ baseURL })
  try {
    const op = await context.newPage()
    await op.goto('/login')
    await enterUsername(op, OPERATOR.username)
    await op.getByLabel('Password', { exact: true }).fill(OPERATOR.password)
    await op.getByRole('button', { name: 'Sign in' }).click()
    await expect(op).toHaveURL(/\/$/)

    await op.goto('/system/general')
    await expect(op.getByRole('region', { name: 'Fetched aliases' })).toBeVisible()
    await expect(op.getByRole('region', { name: 'AI assistant' })).toHaveCount(0)
    expect((await op.request.get('/api/v1/ai/models')).status()).toBe(403)
    const settings = (await (await op.request.get('/api/v1/ai/settings')).json()) as {
      ready: boolean
      keySet?: boolean
    }
    expect(settings.ready).toBe(true)
    expect(settings.keySet).toBeUndefined()

    await op.goto('/firewall/rules')
    const dialog = await askForPrinting(op)
    await dialog.getByRole('button', { name: 'Ask', exact: true }).click()
    await expect(dialog.getByRole('button', { name: 'Review and add' })).toHaveCount(1)
  } finally {
    await context.close()
  }
})

test('a backup holds the key, removing it is offline, and the settings come back from the file', async ({
  page,
}) => {
  await login(page)
  await page.goto('/system/configuration')
  await page.getByRole('tab', { name: 'Backup', exact: true }).click()
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Download backup' }).click()
  const file = await (await download).path()
  const saved = JSON.parse(readFileSync(file, 'utf8')) as {
    ai?: { enabled: boolean; model: string; key: string }
  }
  expect(saved.ai).toEqual({ enabled: true, model: MODEL, key: KEY })

  // Removing the key needs no answer from DeepInfra.
  const before = asked.length
  let card = await openCard(page)
  await card.getByRole('button', { name: 'Remove key' }).click()
  await confirmDialog(page, { confirm: 'Remove' })
  await expect(card.getByLabel('DeepInfra key')).toHaveValue('')
  await expect(card.getByRole('switch', { name: 'AI assistant enabled' })).not.toBeChecked()
  expect(asked.length).toBe(before)
  expect(await readSettings(page)).toMatchObject({ enabled: false, keySet: false })

  // Loading a backup into the draft never touches the settings; its own button does.
  await page.goto('/system/configuration#backup')
  await page.getByLabel('Backup file').setInputFiles(file)
  const summary = page.getByRole('note').filter({ hasText: 'What it would change' })
  const restore = summary.getByRole('button', { name: 'Restore AI assistant settings' })
  await expect(restore).toBeVisible()
  expect(await readSettings(page)).toMatchObject({ keySet: false })
  await restore.click()
  await expect.poll(() => readSettings(page)).toMatchObject({ enabled: true, keySet: true })

  card = await openCard(page)
  await expect(card.getByLabel('DeepInfra key')).not.toHaveValue(KEY)
  await expect(card.getByRole('switch', { name: 'AI assistant enabled' })).toBeChecked()

  // A key is saved now, so the file's settings go over it only once confirmed.
  await card.getByRole('switch', { name: 'AI assistant enabled' }).uncheck()
  await expect.poll(async () => (await readSettings(page)).enabled).toBe(false)
  await page.goto('/system/configuration#backup')
  await page.getByLabel('Backup file').setInputFiles(file)
  const again = page.getByRole('note').filter({ hasText: 'What it would change' })
  const restoreAgain = again.getByRole('button', { name: 'Restore AI assistant settings' })
  await restoreAgain.click()
  await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(restoreAgain).toBeVisible()
  expect((await readSettings(page)).enabled).toBe(false)
  await restoreAgain.click()
  await confirmDialog(page, { confirm: 'Restore' })
  await expect.poll(() => readSettings(page)).toMatchObject({ enabled: true })
})
