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

// A stand-in for an OpenAI-compatible server, where serve.sh lets the assistant
// reach the loopback. Under /v1 it wants a key and lists two models. Under
// /nolist/v1 it wants none and has no list. Neither takes a json_schema reply
// format, so the probe settles on json_object. It answers a question the way a
// model would: with the names the router sent it, which it reads out of the
// context. It records every request, and can hold a question's reply back
// until the caller gives up.
const PORT = 18098
const HOST = `127.0.0.1:${PORT}`
const BASE = `http://${HOST}/v1`
const OPEN = `http://${HOST}/nolist/v1`
const KEY = 'e2e-fixture-key'
const MODEL = 'acme/model-a'
const OTHER = 'acme/model-b'
const TYPED = 'local/model-x'

let standIn: Server | undefined
const seen: { path: string; auth: string; body: string }[] = []
let mode: 'ok' | 'unknown' = 'ok'
let hold = false
let heldNow = 0
let heldEnded = 0

const isChat = (s: { path: string }) => s.path.endsWith('/chat/completions')
const formatOf = (s: { body: string }) =>
  (JSON.parse(s.body) as { response_format?: { type: string } }).response_format?.type ?? 'none'

const readBody = (req: IncomingMessage) =>
  new Promise<string>((resolve) => {
    let body = ''
    req.on('data', (chunk: Buffer) => (body += chunk.toString()))
    req.on('end', () => resolve(body))
  })

/**
 * The reply for the text the router sent: allow the zone and the alias the
 * question names, after the first rule of that zone. Everything it names is a
 * name it found in the context. In 'unknown' mode it names a zone that is not
 * there. Anything that is not a question, the probe's two lines, gets an empty
 * answer.
 */
function answer(user: string) {
  const [context, asking] = user.split('\n\nRequest:\n')
  if (asking === undefined) return { items: [], warnings: [], explanation: 'ok' }
  const view = JSON.parse(context ?? '{}') as {
    zones?: { name: string }[]
    aliases?: { name: string }[]
    rules?: { id: string; zone: string }[]
  }
  const named = (list?: { name: string }[]) =>
    list?.find((x) => new RegExp(`\\b${x.name}\\b`).test(asking))?.name
  const zone = named(view.zones) ?? 'lan'
  const alias = named(view.aliases) ?? ''
  const first = view.rules?.find((r) => r.zone === zone)?.id ?? ''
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
    zone: mode === 'unknown' ? 'nowhere' : zone,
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
      const path = new URL(req.url ?? '', `http://${HOST}`).pathname
      const body = await readBody(req)
      const auth = req.headers.authorization ?? ''
      seen.push({ path, auth, body })
      const json = (status: number, payload: unknown) => {
        res.writeHead(status, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      const open = path.startsWith('/nolist/v1/')
      const prefix = open ? '/nolist/v1' : '/v1'
      const authorised = open || auth === `Bearer ${KEY}`
      if (path === `${prefix}/models`) {
        if (open) return json(404, { error: { message: 'no such route' } })
        if (!authorised)
          return json(401, { error: { code: 'invalid_api_key', message: 'bad key' } })
        return json(200, { data: [{ id: MODEL }, { id: OTHER }] })
      }
      if (path === `${prefix}/chat/completions`) {
        if (!authorised)
          return json(401, { error: { code: 'invalid_api_key', message: 'bad key' } })
        const request = JSON.parse(body) as {
          messages: { role: string; content: string }[]
          response_format?: { type: string }
        }
        if (request.response_format?.type === 'json_schema') {
          return json(400, {
            error: { code: 'unsupported', message: 'json_schema is not accepted' },
          })
        }
        const user = request.messages.find((m) => m.role === 'user')?.content ?? ''
        if (hold && user.includes('Request:')) {
          heldNow++
          res.on('close', () => {
            heldNow--
            if (!res.writableEnded) heldEnded++
          })
          return
        }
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
  hold = false
})

const OPERATOR = { username: 'sam', password: 'an operator for the assistant' }
const headers = { 'X-Requested-With': 'ostiole' }

/** The card on System › General, read after its first answer. */
async function openCard(page: Page) {
  await page.goto('/system/general')
  const card = page.getByRole('region', { name: 'AI Assistant' })
  await expect(card).toBeVisible()
  await expect(card.getByText('Reading…')).toHaveCount(0)
  return card
}

const switchOf = (card: ReturnType<Page['locator']>) =>
  card.getByRole('switch', { name: 'AI Assistant enabled' })
const save = (card: ReturnType<Page['locator']>) =>
  card.getByRole('button', { name: 'Save', exact: true })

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
  return (await reply.json()) as {
    enabled: boolean
    host: string
    endpoint?: string
    model: string
    effort?: string
    keySet?: boolean
    mode?: string
    updated?: string
  }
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
  await expect(card.getByLabel('Endpoint', { exact: true })).toHaveValue('')
  await expect(card.getByLabel('Model', { exact: true })).toBeVisible()
  await expect(card.getByRole('button', { name: 'Load models' })).toBeDisabled()
  await expect(card.getByRole('button', { name: 'Test', exact: true })).toBeDisabled()
  await expect(switchOf(card)).toBeDisabled()

  await page.goto('/firewall/rules')
  await expect(page.getByRole('button', { name: 'Add rule' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Ask AI' })).toHaveCount(0)
  expect(seen).toEqual([])
})

test('set up from nothing: save the address and the key, load the models, pick one and turn it on', async ({
  page,
}) => {
  await login(page)
  const card = await openCard(page)
  const endpoint = card.getByLabel('Endpoint', { exact: true })
  const key = card.getByLabel('Key', { exact: true })

  await endpoint.fill(BASE)
  await expect(card.getByText('This endpoint uses plain http.')).toBeVisible()
  await key.fill(KEY)
  await save(card).click()
  await expect(key).toHaveAttribute('readonly', '')
  await expect(key).not.toHaveValue(KEY)
  await expect(card.getByRole('button', { name: 'Replace' })).toBeVisible()
  await expect(endpoint).toHaveValue(BASE)
  // Saving while it is off asks the endpoint nothing.
  expect(seen).toEqual([])

  // The list is fetched on request, with the key.
  await card.getByRole('button', { name: 'Load models' }).click()
  const model = card.getByLabel('Model', { exact: true })
  await expect(model.locator('option:not([disabled])')).toHaveCount(2)
  const offered = await model
    .locator('option:not([disabled])')
    .evaluateAll((os) => os.map((o) => (o as HTMLOptionElement).value).sort())
  expect(offered).toEqual([MODEL, OTHER].sort())
  expect(seen).toHaveLength(1)
  expect(seen[0]).toMatchObject({ path: '/v1/models', auth: `Bearer ${KEY}` })

  // The picked model and effort go with the switch, in the one save that probes the endpoint.
  await model.selectOption(MODEL)
  const effort = card.getByLabel('Reasoning effort', { exact: true })
  await expect(effort).toHaveValue('low')
  await effort.selectOption('high')
  expect(seen).toHaveLength(1)
  await expect(switchOf(card)).toBeEnabled()
  await switchOf(card).check()
  // It refuses json_schema three times, then takes json_object.
  await expect
    .poll(() => readSettings(page))
    .toMatchObject({ enabled: true, model: MODEL, effort: 'high', mode: 'object' })
  expect(seen.filter(isChat).map(formatOf)).toEqual([
    'json_schema',
    'json_schema',
    'json_schema',
    'json_object',
  ])
  const limits = seen.filter(isChat).map((s) => {
    const b = JSON.parse(s.body) as Record<string, unknown>
    return [b.reasoning_effort, b.max_tokens, b.max_completion_tokens]
  })
  expect(limits.slice(0, 3)).toEqual([
    ['high', 48000, undefined],
    ['high', undefined, 48000],
    [undefined, undefined, 16000],
  ])
  await expect(effort).toBeEnabled()
  await expect(effort).toHaveValue('high')
  await expect(card).not.toContainText(/effort is (not )?sent/i)
  expect(seen.filter(isChat).every((s) => s.auth === `Bearer ${KEY}`)).toBe(true)
  await expect(card.getByText('Reply format: JSON object.')).toBeVisible()
  await expect(key).not.toHaveValue(KEY)

  // Test asks again, and says what it found.
  await card.getByRole('button', { name: 'Test', exact: true }).click()
  await expect(card.getByText('The endpoint answered. Reply format: JSON object.')).toBeVisible()

  // The key is in no answer the router gives.
  const settings = await page.request.get('/api/v1/ai/settings')
  expect(await settings.text()).not.toContain(KEY)
  expect(await readSettings(page)).toMatchObject({ enabled: true, keySet: true, endpoint: BASE })
})

test('ask, read what is sent, review the rule and find it where the reply put it', async ({
  page,
}) => {
  await login(page)
  await seedRules(page)
  await page.goto('/firewall/rules')
  const start = seen.length
  const dialog = await askForPrinting(page)
  await expect(
    dialog.getByText(`Sends your question, router configuration, and known devices to ${HOST}.`),
  ).toBeVisible()

  // The preview is there when asked for, and holds the names and addresses as they are.
  await expect(dialog.locator('#ai-preview')).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Show what will be sent' }).click()
  const sent = (await dialog.locator('#ai-preview').textContent()) ?? ''
  expect(sent).toContain('"name":"payroll_servers"')
  expect(sent).toContain('192.0.2.20')
  expect(sent.endsWith(`\n\nRequest:\n${QUESTION}`)).toBe(true)
  expect(sent).not.toMatch(/ZONE_|ALIAS_|HOST_/)
  expect(seen).toHaveLength(start)

  await dialog.getByRole('button', { name: 'Ask', exact: true }).click()
  await expect(dialog.getByRole('button', { name: 'Review and add' })).toHaveCount(1)
  await expect(dialog.getByRole('listitem')).toContainText('@payroll_servers')
  await expect(dialog.getByText('1,234 tokens in, 56 out.')).toBeVisible()

  // What went out is that text, in the stored format, with the saved key.
  const chats = seen.slice(start).filter(isChat)
  expect(chats).toHaveLength(1)
  const out = chats[0]
  expect(out?.auth).toBe(`Bearer ${KEY}`)
  expect(out ? formatOf(out) : '').toBe('json_object')
  const user = (
    JSON.parse(out?.body ?? '{}') as { messages: { role: string; content: string }[] }
  ).messages.find((m) => m.role === 'user')?.content
  expect(user).toContain('192.0.2.20')
  expect(user?.endsWith(`\n\nRequest:\n${QUESTION}`)).toBe(true)
  expect(sent).toContain(user ?? 'missing')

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

// It stops at the preview: an account may ask six times a minute, and the Stop test below needs them.
test('a word of the question goes as typed, and nothing is withheld', async ({ page }) => {
  await login(page)
  await seedRules(page)
  await page.goto('/firewall/rules')
  const dialog = await askForPrinting(page)
  await dialog.getByLabel('Question').fill(`${QUESTION} for zorblax`)

  await dialog.getByRole('button', { name: 'Show what will be sent' }).click()
  const sent = (await dialog.locator('#ai-preview').textContent()) ?? ''
  expect(sent.endsWith(`\n\nRequest:\n${QUESTION} for zorblax`)).toBe(true)
  expect(sent).not.toContain('NAME_')
  await expect(dialog.getByText('Withheld from the model')).toHaveCount(0)
})

test('what is sent holds none of the secrets planted in the draft, and of a list only its host', async ({
  page,
}) => {
  await login(page)
  await seedRules(page)
  const secrets = [
    'e2e-pppoe-secret',
    'e2e-wg-private-secret',
    'e2e-wg-preshared-secret',
    'e2e-list-user',
    'e2e-list-pass-secret',
    'e2e-path-secret',
    'e2e-query-secret',
    'e2e-fragment-secret',
  ]
  // A draft that is never applied: the secrets are only in what the browser would post.
  const config = await savedConfig(page.request)
  config.interfaces = [
    ...(config.interfaces ?? []),
    {
      name: 'ppp0',
      zone: 'wan',
      enabled: true,
      ipv4: { mode: 'ppp' },
      ipv6: { mode: 'none' },
      pppoe: { parent: 'eth0', username: 'e2e-isp', password: 'e2e-pppoe-secret' },
    },
    {
      name: 'wg9',
      zone: 'lan',
      enabled: true,
      ipv4: { mode: 'static', address: '198.51.100.1/24' },
      ipv6: { mode: 'none' },
      wireguard: {
        privateKey: 'e2e-wg-private-secret',
        peers: [
          {
            name: 'phone',
            enabled: true,
            publicKey: 'e2e-wg-public',
            presharedKey: 'e2e-wg-preshared-secret',
            allowedIps: ['198.51.100.2/32'],
          },
        ],
      },
    },
  ]
  config.aliases = [
    ...(config.aliases ?? []),
    {
      name: 'blocklist',
      type: 'hosts',
      entries: [
        'https://e2e-list-user:e2e-list-pass-secret@lists.example.net/e2e-path-secret/ips.txt?apikey=e2e-query-secret#e2e-fragment-secret',
      ],
    },
  ]

  const start = seen.length
  const preview = await page.request.post('/api/v1/ai/preview', {
    data: { question: QUESTION, config },
    headers,
  })
  expect(preview.ok(), await preview.text()).toBe(true)
  const { text, hash } = (await preview.json()) as { text: string; hash: string }
  for (const secret of secrets) expect(text).not.toContain(secret)
  expect(text).toContain('"listsFrom":["lists.example.net"]')
  expect(text).toContain('wg9/phone')
  expect(text).toContain('198.51.100.2/32')

  const asked = await page.request.post('/api/v1/ai/ask', {
    data: { question: QUESTION, config, previewHash: hash },
    headers,
  })
  expect(asked.ok(), await asked.text()).toBe(true)
  const chats = seen.slice(start).filter(isChat)
  expect(chats).toHaveLength(1)
  for (const secret of secrets) expect(chats[0]?.body).not.toContain(secret)
  expect(chats[0]?.body).toContain('lists.example.net')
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

test('Stop ends the request at the endpoint, keeps the question, and the next ask goes through', async ({
  page,
}) => {
  await login(page)
  await seedRules(page)
  await page.goto('/firewall/rules')
  const dialog = await askForPrinting(page)
  const question = dialog.getByLabel('Question')

  hold = true
  const ended = heldEnded
  await dialog.getByRole('button', { name: 'Ask', exact: true }).click()
  await expect.poll(() => heldNow).toBe(1)
  await expect(question).toHaveAttribute('readonly', '')
  await expect(question).toHaveValue(QUESTION)
  await expect(dialog.getByRole('button', { name: 'Asking…' })).toBeDisabled()

  await dialog.getByRole('button', { name: 'Stop', exact: true }).click()
  await expect(
    dialog.getByText('Stopped. The endpoint may still finish this request and bill it.'),
  ).toBeVisible()
  await expect.poll(() => heldEnded).toBe(ended + 1)
  await expect(question).toHaveValue(QUESTION)
  await expect(question).not.toHaveAttribute('readonly', '')
  await expect(dialog.getByRole('button', { name: 'Cancel', exact: true })).toBeVisible()

  // The router frees the slot a moment after the abort, so a quick ask may meet a busy answer.
  hold = false
  await expect(async () => {
    const again = dialog.getByRole('button', { name: 'Ask again' })
    if (await again.isVisible()) await again.click()
    await dialog.getByRole('button', { name: 'Ask', exact: true }).click()
    await expect(dialog.getByRole('button', { name: 'Review and add' })).toHaveCount(1, {
      timeout: 1000,
    })
  }).toPass({ timeout: 3000 })
})

test('an operator can ask, sees only where it goes, and cannot see the settings', async ({
  page,
  browser,
  baseURL,
}) => {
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
    await expect(op.getByRole('region', { name: 'AI Assistant' })).toHaveCount(0)
    expect((await op.request.get('/api/v1/ai/models')).status()).toBe(403)
    const settings = (await (await op.request.get('/api/v1/ai/settings')).json()) as Record<
      string,
      unknown
    >
    expect(settings).toMatchObject({ ready: true, host: HOST, model: MODEL })
    for (const hidden of ['endpoint', 'effort', 'keySet', 'mode', 'plainHttp', 'updated']) {
      expect(settings).not.toHaveProperty(hidden)
    }

    await op.goto('/firewall/rules')
    const dialog = await askForPrinting(op)
    await expect(
      dialog.getByText(`Sends your question, router configuration, and known devices to ${HOST}.`),
    ).toBeVisible()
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
    assistant?: {
      enabled: boolean
      endpoint: string
      model: string
      effort: string
      mode: string
      key: string
    }
  }
  expect(saved.assistant).toEqual({
    enabled: true,
    endpoint: BASE,
    model: MODEL,
    effort: 'high',
    mode: 'object',
    key: KEY,
  })

  // Removing the key needs no answer from the endpoint, and loading the page asks it nothing.
  const before = seen.length
  let card = await openCard(page)
  await card.getByRole('button', { name: 'Remove key' }).click()
  await confirmDialog(page, { confirm: 'Remove' })
  await expect(card.getByLabel('Key', { exact: true })).toHaveValue('')
  await expect(switchOf(card)).not.toBeChecked()
  expect(seen.length).toBe(before)
  expect(await readSettings(page)).toMatchObject({ enabled: false, keySet: false, endpoint: BASE })

  // Loading a backup into the draft never touches the settings; its own button does.
  await page.goto('/system/configuration#backup')
  await page.getByLabel('Backup file').setInputFiles(file)
  const summary = page.getByRole('note').filter({ hasText: 'What it would change' })
  await expect(summary).toContainText(`on, ${MODEL} at ${HOST}, with a key.`)
  await expect(summary).not.toContainText(/effort/i)
  const restore = summary.getByRole('button', { name: 'Restore AI assistant settings' })
  await expect(restore).toBeVisible()
  expect(await readSettings(page)).toMatchObject({ keySet: false })
  // The endpoint is still saved, so the file's settings go over it only once confirmed.
  await restore.click()
  await confirmDialog(page, { confirm: 'Restore' })
  await expect
    .poll(() => readSettings(page))
    .toMatchObject({ enabled: true, keySet: true, effort: 'high' })
  expect(seen.length).toBe(before)

  card = await openCard(page)
  await expect(card.getByLabel('Key', { exact: true })).not.toHaveValue(KEY)
  await expect(switchOf(card)).toBeChecked()

  // Declining leaves what is saved.
  await switchOf(card).uncheck()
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
  await expect.poll(() => readSettings(page)).toMatchObject({ enabled: true, keySet: true })
})

test('a different endpoint turns the assistant off and takes the key with it, and no other endpoint is ever sent the key', async ({
  page,
}) => {
  await login(page)
  const card = await openCard(page)
  const key = card.getByLabel('Key', { exact: true })
  await expect(key).toHaveValue('A key is saved')
  const before = seen.length

  const endpoint = card.getByLabel('Endpoint', { exact: true })
  await endpoint.fill(OPEN)
  await expect(
    card.getByText(
      'Saving a new endpoint removes the saved key. Type its key here if it needs one.',
    ),
  ).toBeVisible()
  await expect(
    card.getByText(
      'Saving a new endpoint turns the assistant off. Then load its models, pick one and turn it on.',
    ),
  ).toBeVisible()
  // The old endpoint's models are not offered for the new one.
  await expect(card.getByLabel('Model', { exact: true }).locator('option')).toHaveCount(0)
  await expect(card.getByText('Models are not loaded.')).toBeVisible()
  await save(card).click()
  await expect(
    card.getByText('The saved key was removed because the endpoint changed.'),
  ).toBeVisible()
  await expect(key).toHaveValue('')
  await expect(endpoint).toHaveValue(OPEN)
  await expect(switchOf(card)).not.toBeChecked()
  expect(await readSettings(page)).toMatchObject({
    enabled: false,
    keySet: false,
    endpoint: OPEN,
  })
  expect((await readSettings(page)).mode ?? '').toBe('')

  // Nothing went to either endpoint: a save that changes the address asks it nothing.
  expect(seen.slice(before)).toEqual([])
})

test('an endpoint with no list takes a typed model, and turning it on probes it with no key', async ({
  page,
}) => {
  await login(page)
  const before = seen.length
  const card = await openCard(page)
  expect(seen.length).toBe(before)

  await card.getByRole('button', { name: 'Load models' }).click()
  await expect(
    card.getByText("This endpoint does not list its models. Type the model's name."),
  ).toBeVisible()
  const model = card.getByLabel('Model', { exact: true })
  await expect(model).toHaveValue(MODEL)
  await model.fill(TYPED)
  await save(card).click()
  await expect.poll(async () => (await readSettings(page)).model).toBe(TYPED)
  expect(seen.slice(before).filter(isChat)).toEqual([])

  await switchOf(card).check()
  await expect.poll(() => readSettings(page)).toMatchObject({ enabled: true, mode: 'object' })
  await expect(card.getByText('Reply format: JSON object.')).toBeVisible()

  const since = seen.slice(before)
  expect(since.map((s) => s.path)).toContain('/nolist/v1/models')
  const probes = since.filter(isChat)
  expect(probes.length).toBeGreaterThan(0)
  expect(probes.every((s) => s.auth === '')).toBe(true)
  expect(probes.every((s) => (JSON.parse(s.body) as { model: string }).model === TYPED)).toBe(true)
})

test('a save from a form older than another save is refused, and the card shows the newer settings', async ({
  page,
}) => {
  await login(page)
  const card = await openCard(page)
  const now = await readSettings(page)
  expect(now).toMatchObject({ enabled: true, model: TYPED })

  // Another admin switches the assistant off while this page still shows it on.
  const other = await page.request.put('/api/v1/ai/settings', {
    data: {
      enabled: false,
      endpoint: OPEN,
      model: TYPED,
      basedOn: now.updated ?? '',
    },
    headers,
  })
  expect(other.ok(), await other.text()).toBe(true)

  await card.getByLabel('Model', { exact: true }).fill('local/model-y')
  await save(card).click()
  await expect(
    card.getByText('These settings changed elsewhere. Check them and try again.'),
  ).toBeVisible()
  await expect(card.getByLabel('Model', { exact: true })).toHaveValue(TYPED)
  await expect(switchOf(card)).not.toBeChecked()
  expect(await readSettings(page)).toMatchObject({ enabled: false, model: TYPED })
})

test('Remove endpoint takes the card back to never set up, without asking the endpoint', async ({
  page,
}) => {
  await login(page)
  const card = await openCard(page)
  const before = seen.length

  await card.getByRole('button', { name: 'Remove endpoint' }).click()
  await confirmDialog(page, { confirm: 'Remove' })
  await expect(card.getByLabel('Endpoint', { exact: true })).toHaveValue('')
  await expect(card.getByLabel('Model', { exact: true })).toHaveValue('')
  await expect(card.getByRole('button', { name: 'Remove endpoint' })).toHaveCount(0)
  await expect(switchOf(card)).toBeDisabled()
  await expect(card.getByRole('button', { name: 'Load models' })).toBeDisabled()
  expect(await readSettings(page)).toMatchObject({
    enabled: false,
    host: '',
    model: '',
    keySet: false,
  })
  expect(seen.length).toBe(before)

  // The Ask AI button is gone with it.
  await page.goto('/firewall/rules')
  await expect(page.getByRole('button', { name: 'Add rule' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Ask AI' })).toHaveCount(0)
})
