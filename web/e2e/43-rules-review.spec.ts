import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'

import type { Page } from '@playwright/test'

import { expect, test } from './fixtures'
import { confirmDialog, login, reconfigure } from './helpers'

test.describe.configure({ mode: 'serial' })

// Stand-in for an OpenAI-compatible server on loopback, matching 40-ai-explain.spec.ts.
// It reads the rule review findings out of the user message and writes a point
// for each rule they name, plus one for a rule that does not exist.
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

function explanation(user: string) {
  const subject = JSON.parse(user.split(SUBJECT)[1] ?? '{}') as {
    findings?: { rules?: { id?: string }[] }[]
  }
  const ids = [
    ...new Set(
      (subject.findings ?? [])
        .flatMap((f) => (f.rules ?? []).map((r) => r.id ?? ''))
        .filter(Boolean),
    ),
  ]
  const points = ids.map((ref) => ({ kind: 'rule', ref, text: 'Part of a review finding.' }))
  points.push({ kind: 'rule', ref: 'no-such-rule', text: 'Nothing else is affected.' })
  return {
    summary: COPIED,
    points,
    caveats: ['Written from the configuration only.'],
    suggestions: [{ kind: 'none', ref: '', text: 'Move the wide rule below the narrow one.' }],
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

/** Saves the endpoint, key and model, then turns the assistant on (which probes the stand-in). */
async function setUpAssistant(page: Page) {
  const put = (data: object) => page.request.put('/api/v1/ai/settings', { data, headers })
  const current = (await (await page.request.get('/api/v1/ai/settings')).json()) as {
    updated?: string
  }
  const saved = await put({
    enabled: false,
    endpoint: `${base}/v1`,
    model: MODEL,
    key: KEY,
    basedOn: current.updated ?? '',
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

/** Seeds an earlier broad accept rule in lan that shadows a later drop rule. */
async function seedShadowedPair(page: Page) {
  await reconfigure(page.request, (config) => {
    config.rules = [
      ...(config.rules ?? []).filter((r) => r.zone !== 'lan' && r.zone !== 'wan'),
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

test('finds a shadowed pair, explains the review, and removes the shadowed rule in the draft', async ({
  page,
}) => {
  await login(page)
  await seedShadowedPair(page)

  // Before the assistant is set up, Explain all is not shown and nothing is sent.
  await page.goto('/firewall/rules#lan')
  const review = page.locator('[data-rules-review]')
  await expect(review).toBeVisible()
  const shadowedRow = review.locator(
    '[data-review-finding][data-code="shadowed"][data-reason="overridden"]',
  )
  await expect(shadowedRow).toBeVisible()
  await expect(review.getByRole('button', { name: 'Explain all' })).toHaveCount(0)
  expect(seen).toEqual([])

  await setUpAssistant(page)
  const start = seen.length
  await page.reload()
  await expect(shadowedRow).toBeVisible()
  await expect(shadowedRow).toContainText('Rule rev-drop-web is never reached')
  await expect(shadowedRow).toContainText('rev-allow-all')
  await expect(shadowedRow.getByRole('button', { name: 'Move above rev-allow-all' })).toBeVisible()

  // Open the shared Explain dialog for the review and inspect checked facts and preview.
  await review.getByRole('button', { name: 'Explain all' }).click()
  const dialog = page.getByRole('dialog', { name: 'Explain Rule Review' })
  await expect(dialog.getByText(/Sent to 127\.0\.0\.1:\d+\./)).toBeVisible()
  await expect(dialog).toContainText("with Ostiole's rule review findings and the rules they name.")
  const checked = dialog.getByRole('region', { name: 'Checked by Ostiole' })
  await expect(checked).toContainText('1 warning, 1 note.')
  await expect(dialog.getByRole('region', { name: 'From the Model' })).toHaveCount(0)
  expect(seen.slice(start).filter(isChat)).toHaveLength(0)

  await dialog.getByRole('button', { name: 'Show what will be sent' }).click()
  const sent = (await dialog.locator('#explain-preview').textContent()) ?? ''
  expect(sent).toContain('Subject:')
  expect(sent).toContain('"findings"')
  expect(sent).toContain('rev-drop-web')
  expect(sent).toContain('rev-allow-all')
  expect(seen.slice(start).filter(isChat)).toHaveLength(0)

  // Ask the stand-in model and verify the answer stays in its own box with linked rule refs.
  await dialog.getByRole('button', { name: 'Explain', exact: true }).click()
  const model = dialog.getByRole('region', { name: 'From the Model' })
  await expect(model).toContainText(COPIED)
  await expect(model).toContainText('Nothing else is affected.')
  await expect(checked).not.toContainText(COPIED)
  await expect(model.getByRole('link', { name: 'Rule rev-drop-web' })).toHaveAttribute(
    'href',
    '/firewall/rules#lan',
  )
  await expect(model.getByRole('link', { name: 'Rule rev-allow-all' })).toHaveAttribute(
    'href',
    '/firewall/rules#lan',
  )
  await expect(model.getByRole('link')).toHaveCount(2)
  const suggestion = model.locator('[data-suggestions] [data-suggestion]')
  await expect(suggestion).toHaveText('Move the wide rule below the narrow one.')
  await expect(checked).not.toContainText('Move the wide rule below the narrow one.')
  const calls = seen.slice(start).filter(isExplain)
  expect(calls).toHaveLength(1)
  expect(sent).toContain(userOf(calls[0] ?? { body: '{"messages":[]}' }))

  await dialog.getByRole('button', { name: 'Close', exact: true }).last().click()
  await expect(dialog).toHaveCount(0)

  // Remove the shadowed rule via the review's Remove button and shared confirm dialog.
  await shadowedRow.getByRole('button', { name: 'Remove' }).click()
  await confirmDialog(page)

  // The rule leaves the draft, the shadowed finding clears, and the old explanation is dropped.
  await expect(page.getByText('Unapplied changes.')).toBeVisible()
  await expect(page.getByText('Block example web host')).toHaveCount(0)
  await expect(review.locator('[data-review-finding][data-code="shadowed"]')).toHaveCount(0)
  await review.getByRole('button', { name: 'Explain all' }).click()
  const afterEdit = page.getByRole('dialog', { name: 'Explain Rule Review' })
  await expect(afterEdit.getByRole('region', { name: 'Checked by Ostiole' })).toContainText(
    '1 note.',
  )
  await expect(afterEdit.getByRole('region', { name: 'From the Model' })).toHaveCount(0)
  await afterEdit.getByRole('button', { name: 'Close', exact: true }).last().click()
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
