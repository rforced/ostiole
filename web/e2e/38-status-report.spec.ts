import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'

import type { Page } from '@playwright/test'

import { expect, test } from './fixtures'
import { applyAndConfirm, confirmDialog, login, reconfigure, savedConfig } from './helpers'

test.describe.configure({ mode: 'serial' })

// A stand-in for an OpenAI-compatible server, where serve.sh lets the assistant
// reach the loopback. It wants a key and lists two models. It takes no
// json_schema reply format, so the probe settles on json_object. A report's
// digest it answers the way a model would: a headline, the first item it finds
// as a pick, and a summary with no figure in it. It records every request, and
// can hold a report's reply back until the caller gives up, or refuse the key.
const KEY = 'e2e-fixture-key'
const MODEL = 'acme/model-a'
const PICK = 'Worth a read.'
const HEADLINE = 'A quiet day for this router'
// A backup job the third test adds, so the digest holds a name to read back.
const JOB = 'e2e-backup'

let standIn: Server | undefined
let base = ''
let host = ''
const seen: { path: string; auth: string; body: string }[] = []
let mode: 'ok' | 'hold' | 'refuse' = 'ok'
let heldNow = 0
let heldEnded = 0
let picked = ''

const isChat = (s: { path: string }) => s.path.endsWith('/chat/completions')

/** The digest of a report: the one user message that opens with its window. */
const digestOf = (s: { body: string }) => {
  const request = JSON.parse(s.body) as { messages: { role: string; content: string }[] }
  return request.messages.find((m) => m.role === 'user' && m.content.includes('window:'))?.content
}
const isReport = (s: { path: string; body: string }) => isChat(s) && digestOf(s) !== undefined

const readBody = (req: IncomingMessage) =>
  new Promise<string>((resolve) => {
    let body = ''
    req.on('data', (chunk: Buffer) => (body += chunk.toString()))
    req.on('end', () => resolve(body))
  })

/** A reply that keeps to the rules for prose: ASCII words, no figure, and a name only as the digest gives it. */
function summaryReply(digest: string) {
  const ids = [...digest.matchAll(/^\[([a-z]+\.\d+) /gm)].map((m) => m[1] ?? '')
  picked = ids[0] ?? ''
  const job = digest.includes(`backup ${JOB} `) ? ` The backup job ${JOB} is quiet.` : ''
  return {
    headline: HEADLINE,
    picks: picked ? [{ item: picked, why: PICK }] : [],
    summary: `Nothing here needs more than a glance.${job}`,
  }
}

test.beforeAll(async () => {
  const server = createServer((req, res) => {
    void (async () => {
      const path = new URL(req.url ?? '', `http://${host}`).pathname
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
        const request = JSON.parse(body) as {
          messages: { role: string; content: string }[]
          response_format?: { type: string }
        }
        if (request.response_format?.type === 'json_schema') {
          return json(400, {
            error: { code: 'unsupported', message: 'json_schema is not accepted' },
          })
        }
        const digest = request.messages.find(
          (m) => m.role === 'user' && m.content.includes('window:'),
        )?.content
        if (digest === undefined) {
          const probe = { items: [], warnings: [], explanation: 'ok' }
          return json(200, {
            choices: [{ message: { content: JSON.stringify(probe) }, finish_reason: 'stop' }],
          })
        }
        if (mode === 'refuse') return refused()
        if (mode === 'hold') {
          heldNow++
          res.on('close', () => {
            heldNow--
            if (!res.writableEnded) heldEnded++
          })
          return
        }
        return json(200, {
          choices: [
            { message: { content: JSON.stringify(summaryReply(digest)) }, finish_reason: 'stop' },
          ],
          usage: { prompt_tokens: 900, completion_tokens: 60 },
        })
      }
      return json(404, {})
    })()
  })
  standIn = server
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  host = `127.0.0.1:${(server.address() as AddressInfo).port}`
  base = `http://${host}/v1`
})

test.afterAll(() => standIn?.close())

test.beforeEach(() => {
  mode = 'ok'
})

const headers = { 'X-Requested-With': 'ostiole' }

interface Settings {
  enabled: boolean
  reportReady?: boolean
  report?: boolean
  logsReady?: boolean
  sendLogs?: boolean
  keySet?: boolean
  updated?: string
}

async function readSettings(page: Page) {
  const reply = await page.request.get('/api/v1/ai/settings')
  return (await reply.json()) as Settings
}

/** Saves the endpoint, the key and the model, then turns the assistant on: the one save that probes. */
async function setUpAssistant(page: Page) {
  const put = (data: object) => page.request.put('/api/v1/ai/settings', { data, headers })
  const saved = await put({ enabled: false, endpoint: base, model: MODEL, key: KEY, basedOn: '' })
  expect(saved.ok(), await saved.text()).toBe(true)
  const stamp = (await readSettings(page)).updated
  const on = await put({ enabled: true, endpoint: base, model: MODEL, basedOn: stamp })
  expect(on.ok(), await on.text()).toBe(true)
}

const reportCard = (page: Page) => page.getByRole('region', { name: 'Status Report' })

/** Runs a report from the Dashboard card and returns its dialog. */
async function runReport(page: Page) {
  await page.goto('/')
  const card = reportCard(page)
  await expect(card).toBeVisible()
  await expect(card.getByText('Reading…')).toHaveCount(0)
  await card.getByRole('button', { name: 'Run report' }).click()
  const dialog = page.getByRole('dialog', { name: 'Status Report' })
  await expect(dialog.getByRole('heading', { name: /^Warnings/ })).toBeVisible()
  return dialog
}

test('a report from the Dashboard builds with no assistant, and sends nothing', async ({
  page,
}) => {
  await login(page)
  await page.goto('/')
  const card = reportCard(page)
  await expect(card.getByText('No report since the router started.')).toBeVisible()

  await card.getByRole('button', { name: 'Run report' }).click()
  const dialog = page.getByRole('dialog', { name: 'Status Report' })
  await expect(dialog.getByRole('heading', { name: /^Warnings/ })).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Summarise with AI' })).toHaveCount(0)
  await expect(dialog.getByRole('button', { name: 'Show what will be sent' })).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Close', exact: true }).last().click()

  await expect(dialog).toHaveCount(0)
  await expect(card.getByText('Last report')).toBeVisible()
  await expect(card.getByText('No report since the router started.')).toHaveCount(0)
  expect(seen).toEqual([])
})

test('the summaries are switched on beside the assistant, and need it on', async ({ page }) => {
  await login(page)
  await setUpAssistant(page)
  const before = await readSettings(page)
  expect(before.enabled).toBe(true)
  expect(before.reportReady ?? false).toBe(false)
  expect(before.logsReady ?? false).toBe(false)

  await page.goto('/system/general')
  const card = page.getByRole('region', { name: 'AI Assistant' })
  await expect(card).toBeVisible()
  await expect(card.getByText('Reading…')).toHaveCount(0)
  const summaries = card.getByRole('checkbox', { name: 'Summarise status reports' })
  const sendLogs = card.getByRole('checkbox', { name: 'Send firewall log lines' })
  await expect(summaries).not.toBeChecked()
  await expect(sendLogs).not.toBeChecked()
  await expect(
    card.getByText(
      'Sends status report counts, site and device names, and WAF client addresses on demand and with daily notices (which carry the summary as written).',
    ),
  ).toBeVisible()
  await expect(
    card.getByText(
      'Sends one clicked blocked packet, router configuration, and known devices when you press Explain in Firewall › Log.',
    ),
  ).toBeVisible()

  await summaries.check()
  await expect.poll(() => readSettings(page)).toMatchObject({ report: true, reportReady: true })
  await sendLogs.check()
  await expect
    .poll(() => readSettings(page))
    .toMatchObject({
      report: true,
      reportReady: true,
      sendLogs: true,
      logsReady: true,
    })

  // Both switches stay stored while the assistant is off and take effect only while it is on.
  const assistant = card.getByRole('switch', { name: 'AI Assistant enabled' })
  await assistant.uncheck()
  await expect
    .poll(() => readSettings(page))
    .toMatchObject({
      enabled: false,
      report: true,
      sendLogs: true,
    })
  const whileOff = await readSettings(page)
  expect(whileOff.reportReady ?? false).toBe(false)
  expect(whileOff.logsReady ?? false).toBe(false)
  await expect(
    card.getByText(
      'These take effect while the assistant is on, and turn off if you change the endpoint or remove the key.',
    ),
  ).toBeVisible()

  await assistant.check()
  await expect
    .poll(() => readSettings(page))
    .toMatchObject({
      enabled: true,
      reportReady: true,
      logsReady: true,
    })
})

test('a summary is asked for after the exact text is read, and is labelled as the model', async ({
  page,
}) => {
  await login(page)
  await reconfigure(page.request, (config) => {
    config.crons = [
      ...(config.crons ?? []),
      { id: JOB, enabled: true, schedule: '30 3 * * *', kind: 'backup' },
    ]
  })
  try {
    const dialog = await runReport(page)
    const before = seen.filter(isReport).length

    await dialog.getByRole('button', { name: 'Show what will be sent' }).click()
    const sent = (await dialog.locator('#report-sent-user').textContent()) ?? ''
    expect(sent).toContain('window:')
    expect(sent).toContain(`backup ${JOB} `)
    expect(sent).not.toMatch(/\b[A-Z]+_\d+\b/)
    expect(sent).not.toMatch(/\bedge\b/)
    expect(seen.filter(isReport)).toHaveLength(before)

    await dialog.getByRole('button', { name: 'Summarise with AI' }).click()
    const summary = dialog.getByRole('region', { name: 'AI Summary' })
    await expect(summary).toContainText(`Model summary (${MODEL}).`)
    await expect(summary).toContainText(HEADLINE)
    await expect(summary).toContainText('Nothing here needs more than a glance.')
    await expect(summary).toContainText(`The backup job ${JOB} is quiet.`)
    if (picked) await expect(dialog.getByText(`The model says: ${PICK}`)).toBeVisible()
    await expect(dialog.getByRole('heading', { name: /^Warnings/ })).toBeVisible()

    const calls = seen.filter(isReport)
    expect(calls).toHaveLength(before + 1)
    const out = calls.at(-1)
    expect(out?.auth).toBe(`Bearer ${KEY}`)
    expect(out?.body).not.toMatch(/\bedge\b/)

    await dialog.getByRole('button', { name: 'Close', exact: true }).last().click()
    await expect(reportCard(page)).toContainText('with an AI summary')
  } finally {
    // The job is not part of the router the later tests start from.
    await reconfigure(page.request, (config) => {
      config.crons = (config.crons ?? []).filter((c) => c.id !== JOB)
    })
  }
})

test('Stop ends the request, keeps the plain report, and the next try goes through', async ({
  page,
}) => {
  await login(page)
  const dialog = await runReport(page)

  mode = 'hold'
  const ended = heldEnded
  await dialog.getByRole('button', { name: 'Summarise with AI' }).click()
  await expect.poll(() => heldNow).toBe(1)
  await expect(dialog.getByRole('button', { name: 'Summarising…' })).toBeDisabled()

  await dialog.getByRole('button', { name: 'Stop', exact: true }).click()
  await expect(
    dialog.getByText('Stopped. The endpoint may still finish this request and bill it.'),
  ).toBeVisible()
  await expect.poll(() => heldEnded).toBe(ended + 1)
  await expect(dialog.getByRole('heading', { name: /^Warnings/ })).toBeVisible()
  await expect(dialog.getByRole('region', { name: 'AI Summary' })).toHaveCount(0)

  // The router frees the report a moment after the abort, so a quick try may meet a busy answer.
  mode = 'ok'
  await expect(async () => {
    await dialog.getByRole('button', { name: 'Summarise with AI' }).click()
    await expect(dialog.getByRole('region', { name: 'AI Summary' })).toBeVisible({ timeout: 2000 })
  }).toPass()
})

test('a refused key leaves the plain report with its reason, and a retry can succeed', async ({
  page,
}) => {
  await login(page)
  const dialog = await runReport(page)

  mode = 'refuse'
  await dialog.getByRole('button', { name: 'Summarise with AI' }).click()
  await expect(
    dialog.getByText('The summary could not be made. The endpoint refused the key.'),
  ).toBeVisible()
  await expect(dialog.getByRole('heading', { name: /^Warnings/ })).toBeVisible()
  await expect(dialog.getByRole('region', { name: 'AI Summary' })).toHaveCount(0)

  mode = 'ok'
  await dialog.getByRole('button', { name: 'Try again' }).click()
  await expect(dialog.getByRole('region', { name: 'AI Summary' })).toContainText(HEADLINE)
  await expect(dialog.getByText('The summary could not be made.')).toHaveCount(0)
})

test('the daily report is set on Notifications and saved with the configuration', async ({
  page,
}) => {
  await login(page)
  await page.goto('/system/notifications')
  const group = page.getByRole('group', { name: 'Daily report' })
  await expect(group).toBeVisible()
  await expect(group.getByLabel('Time', { exact: true })).toHaveAttribute('placeholder', '07:00')

  await group.getByRole('checkbox', { name: 'Send a daily report' }).check()
  await group.getByLabel('Time', { exact: true }).fill('06:30')
  await group.getByLabel('Time', { exact: true }).press('Tab')
  await applyAndConfirm(page)

  const report = (await savedConfig(page.request)).notifications?.report
  expect(report).toEqual({ enabled: true, time: '06:30' })
})

test('removing the key turns the assistant and the summaries off, and the Dashboard offers none', async ({
  page,
}) => {
  await login(page)
  await page.goto('/system/general')
  const card = page.getByRole('region', { name: 'AI Assistant' })
  await expect(card).toBeVisible()
  await expect(card.getByText('Reading…')).toHaveCount(0)
  await expect(card.getByRole('checkbox', { name: 'Summarise status reports' })).toBeChecked()
  await expect(card.getByRole('checkbox', { name: 'Send firewall log lines' })).toBeChecked()

  await card.getByRole('button', { name: 'Remove key' }).click()
  await expect(
    page.getByText(
      'The AI assistant, status report summaries and sending firewall log lines turn off.',
    ),
  ).toBeVisible()
  await confirmDialog(page, { confirm: 'Remove' })
  await expect(card.getByRole('checkbox', { name: 'Summarise status reports' })).not.toBeChecked()
  await expect(card.getByRole('checkbox', { name: 'Send firewall log lines' })).not.toBeChecked()
  const after = await readSettings(page)
  expect(after.enabled).toBe(false)
  expect(after.report ?? false).toBe(false)
  expect(after.reportReady ?? false).toBe(false)
  expect(after.sendLogs ?? false).toBe(false)
  expect(after.logsReady ?? false).toBe(false)

  const dialog = await runReport(page)
  await expect(dialog.getByRole('button', { name: 'Summarise with AI' })).toHaveCount(0)
  await expect(dialog.getByRole('button', { name: 'Show what will be sent' })).toHaveCount(0)
})
