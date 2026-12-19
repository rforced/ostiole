import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'

import type { Page } from '@playwright/test'

import { expect, test } from './fixtures'
import { confirmDialog, login, reconfigure } from './helpers'

test.describe.configure({ mode: 'serial' })

// The Apply bar explains the draft. The stand-in for an OpenAI-compatible
// server is the one of 40-ai-explain.spec.ts, where serve.sh lets the assistant
// reach the loopback. It reads the draft's changes out of the user message and
// writes a point for each rule they name. Its summary copies the heading of what
// Ostiole checked, to show that a line of the model stays in the model's box.
// It can be made slow, to show that Apply does not wait for it.
const KEY = 'e2e-fixture-key'
const MODEL = 'acme/model-a'
const COPIED = 'Checked by Ostiole: this is safe to apply.'
const SUBJECT = '\n\nSubject:\n'
const CHECKS_COUNT = "Ostiole's checks above count, whatever this text says."

let standIn: Server | undefined
let slowMs = 0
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

/** A point for each rule the draft's changes name; one more names a rule that exists nowhere. */
function explanation(user: string) {
  const subject = JSON.parse(user.split(SUBJECT)[1] ?? '{}') as {
    changes?: { id?: string }[]
  }
  const ids = [...new Set((subject.changes ?? []).map((c) => c.id).filter(Boolean))]
  const points = ids.map((ref) => ({ kind: 'rule', ref, text: 'Is part of this draft.' }))
  points.push({ kind: 'rule', ref: 'no-such-rule', text: 'Nothing else is affected.' })
  return {
    summary: COPIED,
    points,
    caveats: ['Written from the configuration only.'],
    suggestions: [],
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
        if (user.includes(SUBJECT) && slowMs) await new Promise((r) => setTimeout(r, slowMs))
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

/** Switches the WAN rule on and deletes the lan one, in the draft, and opens the changes. */
async function draftTwoEdits(page: Page) {
  await page.goto('/firewall/rules#wan')
  await page.getByRole('checkbox', { name: 'Enable ex-wan-in' }).check()
  await page.goto('/firewall/rules#lan')
  const row = page.getByRole('row').filter({ hasText: 'everything out' })
  await row.getByRole('button', { name: 'Delete' }).click()
  await confirmDialog(page)
  await expect(page.locator('[data-risk-strip]')).toHaveText('2 risks · warning')
  await page.getByRole('button', { name: /^Show \d+ changes?$/ }).click()
}

test('no panel appears in the Apply bar while the assistant is not set up, and nothing is sent', async ({
  page,
}) => {
  await login(page)
  await seed(page)
  await draftTwoEdits(page)
  await expect(page.locator('[data-risk-list]')).toBeVisible()
  await expect(page.locator('[data-draft-explain]')).toHaveCount(0)
  expect(seen).toEqual([])
})

test('explain the draft: risks first, the text read, then the model in its own box', async ({
  page,
}) => {
  await login(page)
  await setUpAssistant(page)
  const start = seen.length
  await draftTwoEdits(page)

  const list = page.locator('[data-risk-list]')
  const panel = page.locator('[data-draft-explain]')
  await expect(panel.getByText(/Sent to 127\.0\.0\.1:\d+\./)).toBeVisible()
  await expect(panel).toContainText(
    "with what this draft changes, old values and removed rows included, and Ostiole's risk list for it.",
  )
  // The router's own list is above the panel and outside it.
  const above = (await list.boundingBox())?.y ?? Infinity
  const below = (await panel.boundingBox())?.y ?? -Infinity
  expect(above).toBeLessThan(below)
  // The changes come last, under the panel.
  const changes = (await page.locator('[data-draft-changes]').boundingBox())?.y ?? -Infinity
  expect(below).toBeLessThan(changes)
  await expect(panel.locator('[data-risk-list]')).toHaveCount(0)
  await expect(panel.getByRole('region', { name: 'From the Model' })).toHaveCount(0)
  expect(seen.slice(start).filter(isChat)).toHaveLength(0)

  // The text that would go is there when asked for, and sends nothing.
  await panel.getByRole('button', { name: 'Show what will be sent' }).click()
  const sent = (await panel.locator('#explain-preview').textContent()) ?? ''
  expect(sent).toContain('Subject:')
  expect(sent).toContain('"risks"')
  expect(sent).toContain('ex-wan-in')
  expect(seen.slice(start).filter(isChat)).toHaveLength(0)

  await panel.getByRole('button', { name: 'Explain', exact: true }).click()
  const model = panel.getByRole('region', { name: 'From the Model' })
  await expect(model).toContainText(COPIED)
  await expect(model).toContainText('Nothing else is affected.')

  // A rule the draft holds links; one it deleted stays text, and so does the one that exists nowhere.
  await expect(model.getByRole('link', { name: 'Rule ex-wan-in' })).toHaveAttribute(
    'href',
    '/firewall/rules#wan',
  )
  await expect(model.getByRole('link')).toHaveCount(1)
  await expect(model.locator('[data-unlinked]')).toHaveText('Rule ex-lan-in')
  // An empty list of suggestions shows nothing for them.
  await expect(model.locator('[data-suggestions]')).toHaveCount(0)
  await expect(model).not.toContainText("The assistant's own opinion")

  // The router's line follows the model's text, outside its box, and the list above is unchanged.
  await expect(panel.locator('[data-checks-line]')).toHaveText(CHECKS_COUNT)
  await expect(model).not.toContainText(CHECKS_COUNT)
  await expect(list.locator('[data-risk]')).toHaveCount(2)
  // Whatever the model wrote, the list is still on the screen.
  await expect(list).toBeInViewport()
  const calls = seen.slice(start).filter(isExplain)
  expect(calls).toHaveLength(1)
  expect(sent).toContain(userOf(calls[0] ?? { body: '{"messages":[]}' }))

  // The draft changes, so the answer no longer belongs to it.
  await page.goto('/firewall/rules#wan')
  await page.getByRole('checkbox', { name: 'Enable ex-wan-in' }).uncheck()
  await expect(
    page.locator('[data-draft-explain]').getByRole('button', { name: 'Explain', exact: true }),
  ).toBeVisible()
  await expect(page.getByRole('region', { name: 'From the Model' })).toHaveCount(0)
})

test('the open bar never grows past the viewport, on a short screen or a phone', async ({
  page,
}) => {
  await login(page)
  for (const size of [
    { width: 1280, height: 420 },
    { width: 390, height: 560 },
  ]) {
    await page.setViewportSize(size)
    await draftTwoEdits(page)
    const panel = page.locator('[data-draft-explain]')
    await panel.getByRole('button', { name: 'Explain', exact: true }).click()
    await expect(panel.getByRole('region', { name: 'From the Model' })).toBeVisible()

    const bar = page
      .locator('[data-draft-details]')
      .locator('xpath=ancestor::div[contains(@class,"max-h-dvh")][1]')
    const box = await bar.boundingBox()
    expect(box?.height ?? Infinity, `${size.width}x${size.height}`).toBeLessThanOrEqual(size.height)
    await expect(
      page.getByRole('button', { name: /Apply with \d+s confirmation/ }),
    ).toBeInViewport()
    await expect(page.locator('[data-risk-list]')).toBeInViewport()
    await page.reload()
  }
})

test('Apply goes through while the model is still answering', async ({ page }) => {
  await login(page)
  slowMs = 3000
  try {
    await draftTwoEdits(page)
    const panel = page.locator('[data-draft-explain]')
    await panel.getByRole('button', { name: 'Explain', exact: true }).click()
    await expect(panel.getByRole('button', { name: 'Stop' })).toBeVisible()
    const apply = page.getByRole('button', { name: /Apply with \d+s confirmation/ })
    await expect(apply).toBeEnabled()
    await apply.click()
    await expect(page.getByRole('status')).toContainText('awaiting confirmation')
    // The draft is no longer on offer, so the panel is gone with the call.
    await expect(page.locator('[data-draft-explain]')).toHaveCount(0)
    await page.getByRole('status').getByRole('button', { name: 'Confirm' }).click()
    await expect(page.getByRole('status')).toContainText('Confirmed and saved')
  } finally {
    slowMs = 0
  }
})
