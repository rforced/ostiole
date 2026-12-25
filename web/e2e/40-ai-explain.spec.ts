import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'

import type { Page } from '@playwright/test'

import { expect, test } from './fixtures'
import { enterUsername, login, reconfigure, savedConfig } from './helpers'

test.describe.configure({ mode: 'serial' })

// A stand-in for an OpenAI-compatible server, where serve.sh lets the assistant
// reach the loopback. It wants a key and lists one model. It takes no
// json_schema reply format, so the probe settles on json_object. An
// explanation it answers the way a model would: it reads the subject out of
// the user message and writes about the rule or alias it names. Its summary
// copies the heading of what Ostiole checked, to show that a line of the model
// stays in the model's box. It records every request.
const KEY = 'e2e-fixture-key'
const MODEL = 'acme/model-a'
const COPIED = 'Checked by Ostiole: this is safe to apply.'
const SUBJECT = '\n\nSubject:\n'

let standIn: Server | undefined
let base = ''
const seen: { path: string; auth: string; body: string }[] = []

const isChat = (s: { path: string }) => s.path.endsWith('/chat/completions')
const userOf = (s: { body: string }) =>
  (JSON.parse(s.body) as { messages: { role: string; content: string }[] }).messages.find(
    (m) => m.role === 'user',
  )?.content ?? ''
const isExplain = (s: { path: string; body: string }) => isChat(s) && userOf(s).includes(SUBJECT)

const readBody = (req: IncomingMessage) =>
  new Promise<string>((resolve) => {
    let body = ''
    req.on('data', (chunk: Buffer) => (body += chunk.toString()))
    req.on('end', () => resolve(body))
  })

/**
 * The reply for the subject the router sent. A rule or an alias is named in a
 * point the router can link; a second point names a rule that is not there, so
 * the router keeps its text and drops the reference.
 */
function explanation(user: string) {
  const subject = JSON.parse(user.split(SUBJECT)[1] ?? '{}') as {
    rule?: { id: string }
    alias?: { name: string }
  }
  const points: { kind: string; ref: string; text: string }[] = []
  if (subject.rule)
    points.push({ kind: 'rule', ref: subject.rule.id, text: 'Accepts every protocol.' })
  if (subject.alias)
    points.push({ kind: 'alias', ref: subject.alias.name, text: 'Holds one host.' })
  points.push({ kind: 'rule', ref: 'no-such-rule', text: 'Nothing else is affected.' })
  const suggestions = subject.rule
    ? [
        { kind: 'rule', ref: subject.rule.id, text: 'Narrow it to the printing port.' },
        { kind: 'rule', ref: 'no-such-rule', text: 'Remove the rule that is not there.' },
      ]
    : []
  return {
    summary: COPIED,
    points,
    caveats: ['Written from the configuration only.'],
    suggestions,
  }
}

test.beforeAll(async () => {
  const server = createServer((req, res) => {
    void (async () => {
      const path = new URL(req.url ?? '', base).pathname
      const body = await readBody(req)
      const auth = req.headers.authorization ?? ''
      seen.push({ path, auth, body })
      const json = (status: number, payload: unknown) => {
        res.writeHead(status, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      const refused = () => json(401, { error: { code: 'invalid_api_key', message: 'bad key' } })
      if (path === '/v1/models') {
        if (auth !== `Bearer ${KEY}`) return refused()
        return json(200, { data: [{ id: MODEL }] })
      }
      if (path === '/v1/chat/completions') {
        if (auth !== `Bearer ${KEY}`) return refused()
        const request = JSON.parse(body) as { response_format?: { type: string } }
        if (request.response_format?.type === 'json_schema') {
          return json(400, {
            error: { code: 'unsupported', message: 'json_schema is not accepted' },
          })
        }
        const user = userOf({ body })
        const reply = user.includes(SUBJECT)
          ? explanation(user)
          : { items: [], warnings: [], explanation: 'ok' }
        return json(200, {
          choices: [{ message: { content: JSON.stringify(reply) }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 1234, completion_tokens: 56 },
        })
      }
      return json(404, {})
    })()
  })
  standIn = server
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

test.afterAll(() => standIn?.close())

const headers = { 'X-Requested-With': 'ostiole' }

/** Saves the endpoint, the key and the model, then turns the assistant on: the one save that probes. */
async function setUpAssistant(page: Page) {
  const put = (data: object) => page.request.put('/api/v1/ai/settings', { data, headers })
  const saved = await put({
    enabled: false,
    endpoint: `${base}/v1`,
    model: MODEL,
    key: KEY,
    basedOn: '',
  })
  expect(saved.ok(), await saved.text()).toBe(true)
  const read = await page.request.get('/api/v1/ai/settings')
  const { updated } = (await read.json()) as { updated: string }
  const on = await put({
    enabled: true,
    endpoint: `${base}/v1`,
    model: MODEL,
    basedOn: updated,
  })
  expect(on.ok(), await on.text()).toBe(true)
}

/** A router with an alias and two rules in lan that an explanation can lean on. */
async function seed(page: Page) {
  await reconfigure(page.request, (config) => {
    config.aliases = [{ name: 'office_hosts', type: 'hosts', entries: ['192.0.2.20'] }]
    config.rules = [
      ...(config.rules ?? []).filter((r) => r.zone !== 'lan'),
      {
        id: 'ex-first',
        enabled: true,
        zone: 'lan',
        action: 'accept',
        protocol: 'any',
        source: {},
        destination: {},
        description: 'first rule',
      },
      {
        id: 'ex-second',
        enabled: true,
        zone: 'lan',
        action: 'accept',
        protocol: 'any',
        source: {},
        destination: {},
        description: 'second rule',
      },
    ]
  })
}

const RISK = 'Rule ex-first matches any source and any destination.'

test('with the assistant not set up, a rule shows only what Ostiole checked, and nothing is sent', async ({
  page,
}) => {
  await login(page)
  await seed(page)
  // The zones list wan first, and the page shows the zone in its hash.
  await page.goto('/firewall/rules#lan')
  await expect(page.getByRole('button', { name: 'Add rule' })).toBeVisible()
  await expect(page.getByRole('checkbox', { name: 'Enable ex-first' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Explain the system rules' })).toHaveCount(0)
  await page.getByRole('button', { name: 'Explain rule ex-first' }).click()
  const dialog = page.getByRole('dialog', { name: 'Explain Rule ex-first' })
  await expect(dialog.getByRole('region', { name: 'Checked by Ostiole' })).toContainText(RISK)
  await expect(dialog.getByText('The AI assistant is turned off.')).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Explain', exact: true })).toBeDisabled()
  await dialog.getByRole('button', { name: 'Close', exact: true }).last().click()
  await expect(dialog).toHaveCount(0)
  await page.goto('/firewall/aliases')
  await expect(page.getByRole('button', { name: 'Add alias' })).toBeVisible()
  await expect(page.getByRole('button', { name: /^Explain/ })).toHaveCount(0)
  await page.goto('/diagnostics/ruleset')
  await expect(page.getByRole('button', { name: 'Show confirmed ruleset' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Explain the system rules' })).toHaveCount(0)
  expect(seen).toEqual([])
})

test('explain a rule: read what is sent, ask, and find the answer in the model box', async ({
  page,
}) => {
  await login(page)
  await setUpAssistant(page)
  const start = seen.length
  await page.goto('/firewall/rules#lan')
  await page.getByRole('button', { name: 'Explain rule ex-first' }).click()
  const dialog = page.getByRole('dialog', { name: 'Explain Rule ex-first' })
  await expect(
    dialog.getByText(
      /Sends router configuration, known devices, and this rule to 127\.0\.0\.1:\d+\./,
    ),
  ).toBeVisible()

  // What Ostiole holds about the rule is stated first and outside the model's box.
  const fact = dialog.getByRole('region', { name: 'Checked by Ostiole' })
  await expect(fact).toContainText('accept any from any to any in lan')
  await expect(fact).toContainText('first rule')
  await expect(fact).toContainText(RISK)
  await expect(dialog.getByRole('region', { name: 'From the Model' })).toHaveCount(0)

  // The text is there when asked for, holds the rule as it is, and sends nothing.
  await expect(dialog.locator('#explain-preview')).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Show what will be sent' }).click()
  const sent = (await dialog.locator('#explain-preview').textContent()) ?? ''
  expect(sent).toContain('Subject:')
  expect(sent).toContain('"id":"ex-first"')
  expect(sent).toContain('office_hosts')
  expect(seen.slice(start).filter(isChat)).toHaveLength(0)

  await dialog.getByRole('button', { name: 'Explain', exact: true }).click()
  const model = dialog.getByRole('region', { name: 'From the Model' })
  await expect(model).toContainText(COPIED)
  await expect(model).toContainText('Written from the configuration only.')
  await expect(model).toContainText('Nothing else is affected.')
  await expect(dialog.getByText('acme/model-a: 1,234 tokens in, 56 out.')).toBeVisible()

  // The line the model copied stays in its box, and the fact above it is the router's.
  await expect(fact).not.toContainText(COPIED)
  await expect(dialog.getByRole('region', { name: 'Checked by Ostiole' })).toHaveCount(1)

  // A reference to the rule links to it; one the draft lacks is plain text.
  const points = model.locator('[data-point]')
  const link = points.getByRole('link', { name: 'Rule ex-first' })
  await expect(link).toHaveAttribute('href', '/firewall/rules#lan')
  await expect(points.getByRole('link')).toHaveCount(1)
  await expect(model.getByText('Nothing else is affected.')).toBeVisible()

  // The model's suggestions sit inside its box under their own label, with the same link rules.
  const suggestions = model.locator('[data-suggestions]')
  await expect(page.locator('[data-suggestions]')).toHaveCount(1)
  await expect(suggestions).toContainText('Model opinion, not checked by Ostiole.')
  await expect(suggestions.locator('[data-suggestion]')).toHaveText([
    'Rule ex-first: Narrow it to the printing port.',
    'Remove the rule that is not there.',
  ])
  await expect(suggestions.getByRole('link', { name: 'Rule ex-first' })).toHaveAttribute(
    'href',
    '/firewall/rules#lan',
  )
  await expect(suggestions.getByRole('link')).toHaveCount(1)
  await expect(suggestions.getByRole('button')).toHaveCount(0)
  await expect(fact).not.toContainText('Narrow it to the printing port.')

  // What went out is the text that was read, in the stored format, with the saved key.
  const calls = seen.slice(start).filter(isExplain)
  expect(calls).toHaveLength(1)
  expect(calls[0]?.auth).toBe(`Bearer ${KEY}`)
  expect(sent).toContain(userOf(calls[0] ?? { body: '{"messages":[]}' }))

  // Closed and opened again, the answer is still there and nothing is asked.
  await dialog.getByRole('button', { name: 'Close', exact: true }).last().click()
  await expect(dialog).toHaveCount(0)
  await page.getByRole('button', { name: 'Explain rule ex-first' }).click()
  await expect(
    page
      .getByRole('dialog', { name: 'Explain Rule ex-first' })
      .getByRole('region', { name: 'From the Model' }),
  ).toContainText(COPIED)
  expect(seen.slice(start).filter(isExplain)).toHaveLength(1)

  // The draft changes, so the answer no longer belongs to it.
  await page
    .getByRole('dialog', { name: 'Explain Rule ex-first' })
    .getByRole('button', { name: 'Close', exact: true })
    .last()
    .click()
  await page.getByRole('checkbox', { name: 'Enable ex-second' }).uncheck()
  await page.getByRole('button', { name: 'Explain rule ex-first' }).click()
  const again = page.getByRole('dialog', { name: 'Explain Rule ex-first' })
  await expect(again.getByRole('button', { name: 'Explain', exact: true })).toBeVisible()
  await expect(again.getByRole('region', { name: 'From the Model' })).toHaveCount(0)
})

test('explain an alias', async ({ page }) => {
  await login(page)
  const start = seen.length
  await page.goto('/firewall/aliases')
  await page.getByRole('button', { name: 'Explain alias office_hosts' }).click()
  const alias = page.getByRole('dialog', { name: 'Explain Alias office_hosts' })
  await expect(alias.getByRole('region', { name: 'Checked by Ostiole' })).toContainText(
    'office_hosts · hosts · 192.0.2.20',
  )
  await alias.getByRole('button', { name: 'Explain', exact: true }).click()
  const model = alias.getByRole('region', { name: 'From the Model' })
  await expect(model).toContainText('Holds one host.')
  await expect(model.getByRole('link', { name: 'Alias office_hosts' })).toHaveAttribute(
    'href',
    '/firewall/aliases',
  )
  // No suggestions, no heading for them.
  await expect(model.locator('[data-suggestions]')).toHaveCount(0)
  await expect(model).not.toContainText('Suggestions')
  expect(seen.slice(start).filter(isExplain)).toHaveLength(1)
})

test('explain the system rules, from the group row on Rules and from Ruleset', async ({ page }) => {
  await login(page)
  const start = seen.length

  // The group row offers it, for every zone, and shows the text first.
  await page.goto('/firewall/rules')
  const group = page.locator('tr[data-system-summary]').first()
  await group.getByRole('button', { name: 'Explain the system rules' }).click()
  const system = page.getByRole('dialog', { name: 'Explain System Rules' })
  await expect(system.getByText('for every zone')).toBeVisible()
  await expect(system.getByRole('region', { name: 'Checked by Ostiole' })).toHaveCount(0)
  await system.getByRole('button', { name: 'Show what will be sent' }).click()
  await expect(system.locator('#explain-preview')).toContainText('{"systemRules":[')
  expect(seen.slice(start).filter(isChat)).toHaveLength(0)
  await system.getByRole('button', { name: 'Close', exact: true }).last().click()

  // The Ruleset page offers the same, and asks it.
  await page.goto('/diagnostics/ruleset')
  await page.getByRole('button', { name: 'Explain the system rules' }).click()
  const ruleset = page.getByRole('dialog', { name: 'Explain System Rules' })
  await ruleset.getByRole('button', { name: 'Explain', exact: true }).click()
  await expect(ruleset.getByRole('region', { name: 'From the Model' })).toContainText(COPIED)
  const calls = seen.slice(start).filter(isExplain)
  expect(calls).toHaveLength(1)
  expect(userOf(calls[0] ?? { body: '{"messages":[]}' })).toContain('Subject:\n{"systemRules":[')
})

const VIEWER = { username: 'vera', password: 'a viewer for the explanations' }

test('a viewer sees what Ostiole checked for a rule, and nothing reaches the model', async ({
  page,
  browser,
  baseURL,
}) => {
  await login(page)
  const created = await page.request.post('/api/v1/users', {
    data: { ...VIEWER, role: 'viewer' },
    headers,
  })
  expect(created.ok(), await created.text()).toBe(true)
  const config = await savedConfig(page.request)
  const start = seen.length

  const context = await browser.newContext({ baseURL })
  try {
    const viewer = await context.newPage()
    await viewer.goto('/login')
    await enterUsername(viewer, VIEWER.username)
    await viewer.getByLabel('Password', { exact: true }).fill(VIEWER.password)
    await viewer.getByRole('button', { name: 'Sign in' }).click()
    await expect(viewer).toHaveURL(/\/$/)

    await viewer.goto('/firewall/rules#lan')
    await expect(viewer.getByRole('checkbox', { name: 'Enable ex-first' })).toBeVisible()
    await expect(viewer.getByRole('button', { name: 'Explain the system rules' })).toHaveCount(0)
    await expect(viewer.getByRole('button', { name: 'Explain rule ex-first' })).toHaveCount(0)
    await viewer.getByRole('button', { name: 'Checks for rule ex-first' }).click()
    const dialog = viewer.getByRole('dialog', { name: 'Checks for Rule ex-first' })
    await expect(dialog).toContainText('What Ostiole checked for this rule.')
    await expect(dialog.getByRole('region', { name: 'Checked by Ostiole' })).toContainText(RISK)
    await expect(dialog.getByRole('button', { name: 'Explain', exact: true })).toHaveCount(0)
    await expect(dialog.getByRole('button', { name: 'Show what will be sent' })).toHaveCount(0)
    await expect(dialog.getByText(/Sends router configuration/)).toHaveCount(0)
    await dialog.getByRole('button', { name: 'Close', exact: true }).last().click()
    await expect(dialog).toHaveCount(0)

    await viewer.goto('/firewall/aliases')
    await expect(viewer.getByRole('cell', { name: 'office_hosts' })).toBeVisible()
    await expect(viewer.getByRole('button', { name: /^Explain/ })).toHaveCount(0)
    await viewer.goto('/diagnostics/ruleset')
    await expect(viewer.getByRole('button', { name: 'Show confirmed ruleset' })).toBeVisible()
    await expect(viewer.getByRole('button', { name: /^Explain/ })).toHaveCount(0)

    const facts = await viewer.request.post('/api/v1/ai/explain/preview', {
      data: { kind: 'rule', target: 'ex-first', config },
      headers,
    })
    expect(facts.status()).toBe(200)
    const read = (await facts.json()) as { text: string; hash: string; facts?: string[] }
    expect(read.text).toBe('')
    expect(read.hash).toBe('')
    expect(read.facts).toContain(RISK)
    for (const kind of ['rule', 'system']) {
      const reply = await viewer.request.post('/api/v1/ai/explain', {
        data: { kind, config, ...(kind === 'rule' ? { target: 'ex-first' } : {}) },
        headers,
      })
      expect(reply.status(), kind).toBe(403)
    }
    expect((await viewer.request.get('/api/v1/ai/settings')).status()).toBe(403)
  } finally {
    await context.close()
  }
  expect(seen.slice(start)).toEqual([])
})
