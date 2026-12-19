import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'

import type { Page } from '@playwright/test'

import { expect, test } from './fixtures'
import { login } from './helpers'

test.describe.configure({ mode: 'serial' })

// Stand-in for an OpenAI-compatible server on loopback, matching 40-ai-explain.spec.ts.
const KEY = 'e2e-fixture-key'
const MODEL = 'acme/model-a'
const SUBJECT = '\n\nSubject:\n'
const SUMMARY = 'Blocked by rule block-web on eth1.'
const POINT = 'Matched TCP traffic to port 443.'
const SUGGESTION = 'Check whether the host at 203.0.113.10 still serves port 443.'
const FIXED_FACT =
  'Explained against the rules as they are now. They may have changed since this packet.'

const DROP_TIME = '2026-12-12T14:30:00Z'
const SEEDED_ENTRIES = [
  {
    seq: 12,
    time: '2026-12-12T14:28:00Z',
    kind: 'other',
    prefix: 'custom:',
    action: 'drop',
    in: 'eth1',
    family: 'ipv4',
    proto: 'tcp',
    src: '198.51.100.20',
    dst: '203.0.113.10',
    dstPort: 80,
    length: 60,
  },
  {
    seq: 15,
    time: '2026-12-12T14:29:00Z',
    kind: 'rule',
    ruleId: 'allow-dns',
    action: 'accept',
    in: 'eth1',
    family: 'ipv4',
    proto: 'udp',
    src: '198.51.100.20',
    srcPort: 51000,
    dst: '203.0.113.53',
    dstPort: 53,
    length: 60,
  },
  {
    seq: 20,
    time: DROP_TIME,
    kind: 'rule',
    ruleId: 'block-web',
    action: 'drop',
    in: 'eth1',
    family: 'ipv4',
    proto: 'tcp',
    src: '198.51.100.20',
    srcPort: 50000,
    dst: '203.0.113.10',
    dstPort: 443,
    tcpFlags: 'SYN',
    length: 60,
  },
]

test.use({ fakeFirewallLog: { entries: SEEDED_ENTRIES } })

let standIn: Server | undefined
let base = ''
const seen: { path: string; auth: string; body: string }[] = []

const isChat = (s: { path: string }) => s.path.endsWith('/chat/completions')
const userOf = (s: { body: string }) =>
  (JSON.parse(s.body) as { messages: { role: string; content: string }[] }).messages.find(
    (m) => m.role === 'user',
  )?.content ?? ''
const readBody = (req: IncomingMessage) =>
  new Promise<string>((resolve) => {
    let body = ''
    req.on('data', (chunk: Buffer) => (body += chunk.toString()))
    req.on('end', () => resolve(body))
  })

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
          ? {
              summary: SUMMARY,
              points: [{ kind: 'none', ref: '', text: POINT }],
              caveats: ['Explained from the running configuration.'],
              suggestions: [{ kind: 'none', ref: '', text: SUGGESTION }],
            }
          : { items: [], warnings: [], explanation: 'ok' }
        return json(200, {
          choices: [{ message: { content: JSON.stringify(reply) }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 100, completion_tokens: 20 },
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

async function setAssistant(page: Page, sendLogs: boolean) {
  const put = (data: object) => page.request.put('/api/v1/ai/settings', { data, headers })
  const current = (await (await page.request.get('/api/v1/ai/settings')).json()) as {
    updated?: string
    keySet?: boolean
  }
  let updated = current.updated ?? ''
  if (!current.keySet) {
    const saved = await put({
      enabled: false,
      endpoint: `${base}/v1`,
      model: MODEL,
      key: KEY,
      basedOn: updated,
    })
    expect(saved.ok(), await saved.text()).toBe(true)
    updated = (
      (await (await page.request.get('/api/v1/ai/settings')).json()) as {
        updated: string
      }
    ).updated
  }
  const on = await put({
    enabled: true,
    sendLogs,
    endpoint: `${base}/v1`,
    model: MODEL,
    basedOn: updated,
  })
  expect(on.ok(), await on.text()).toBe(true)
}

test('explains a seeded dropped packet end to end and returns 404 entry_gone for one the ring does not hold', async ({
  page,
}) => {
  await login(page)

  // Assistant on, sendLogs off: real seeded rows appear, no button on any row.
  await setAssistant(page, false)
  await page.goto('/firewall/log')
  const logCard = page.getByRole('region', { name: 'Log', exact: true })
  await expect(logCard.locator('tbody tr')).toHaveCount(3)
  await expect(logCard.getByRole('button', { name: 'Why was this blocked' })).toHaveCount(0)

  // Turn sendLogs on: only the eligible drop row (block-web) gets the button.
  await setAssistant(page, true)
  const start = seen.length
  await page.reload()
  await expect(logCard.locator('tbody tr')).toHaveCount(3)
  const explainButtons = logCard.getByRole('button', { name: 'Why was this blocked' })
  await expect(explainButtons).toHaveCount(1)
  await expect(
    logCard.locator('tbody tr', { hasText: 'block-web' }).getByRole('button', {
      name: 'Why was this blocked',
    }),
  ).toBeVisible()
  await expect(
    logCard.locator('tbody tr', { hasText: 'allow-dns' }).getByRole('button', {
      name: 'Why was this blocked',
    }),
  ).toHaveCount(0)

  // Opening the dialog shows the row's checked facts and sends nothing yet.
  await explainButtons.click()
  const dialog = page.getByRole('dialog', { name: 'Why Was This Blocked' })
  await expect(dialog).toBeVisible()
  const checked = dialog.getByRole('region', { name: 'Checked by Ostiole' })
  await expect(checked).toContainText('block-web')
  await expect(checked).toContainText('203.0.113.10:443')
  expect(seen.slice(start).filter(isChat)).toHaveLength(0)

  // Pressing Explain posts ONLY { kind: 'log', seq, time } and explains the real ring entry.
  const responsePromise = page.waitForResponse(
    (res) => res.url().endsWith('/api/v1/ai/explain') && res.request().method() === 'POST',
  )
  await dialog.getByRole('button', { name: 'Explain', exact: true }).click()
  const res = await responsePromise
  const sentBody = res.request().postDataJSON() as Record<string, unknown>
  expect(sentBody).toEqual({ kind: 'log', seq: 20, time: DROP_TIME })
  expect(res.status()).toBe(200)

  const chats = seen.slice(start).filter(isChat)
  expect(chats).toHaveLength(1)
  const chat = chats[0]
  if (!chat) throw new Error('expected one chat request')
  const promptUser = userOf(chat)
  expect(promptUser).toContain('"ruleId":"block-web"')
  expect(promptUser).toContain('"dst":"203.0.113.10"')
  expect(promptUser).not.toContain('"length"')

  await expect(dialog).toContainText(SUMMARY)
  await expect(dialog).toContainText(POINT)
  await expect(checked).toContainText(FIXED_FACT)
  const model = dialog.getByRole('region', { name: 'From the Model' })
  await expect(model.locator('[data-suggestions] [data-suggestion]')).toHaveText(SUGGESTION)
  await expect(checked).not.toContainText(SUGGESTION)

  // An entry the ring does not hold gets exactly 404 entry_gone.
  const gone = await page.request.post('/api/v1/ai/explain', {
    headers,
    data: { kind: 'log', seq: 5, time: '2026-12-12T14:20:00Z' },
  })
  expect(gone.status()).toBe(404)
  expect((await gone.json()) as { code?: string }).toMatchObject({ code: 'entry_gone' })
})
