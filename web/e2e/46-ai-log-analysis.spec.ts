import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'

import type { Page } from '@playwright/test'

import { expect, test } from './fixtures'
import { enterUsername, login, reconfigure } from './helpers'

test.describe.configure({ mode: 'serial' })

const KEY = 'e2e-log-analysis-key'
const MODEL = 'acme/model-a'
const ATTACKER = '203.0.113.42'
const NOW = Date.now()
const minsAgo = (m: number) => new Date(NOW - m * 60_000).toISOString()

const SEEDED_FW = Array.from({ length: 22 }, (_, i) => ({
  time: minsAgo(i + 1),
  kind: 'protect-scanner',
  action: 'drop',
  zone: 'wan',
  in: 'eth0',
  family: 'ipv4',
  proto: 'tcp',
  src: ATTACKER,
  dst: '198.51.100.1',
  dstPort: 1000 + i,
  length: 60,
}))

const SEEDED_WAF = Array.from({ length: 8 }, (_, i) => ({
  logged: minsAgo(i + 1),
  time: new Date(NOW - 48 * 3600_000).toISOString(),
  id: `waf-${i}`,
  site: 'app',
  client: ATTACKER,
  method: 'POST',
  uri: '/login',
  status: 403,
  verdict: 'blocked',
  rules: [{ id: 942100, message: 'SQL Injection Attack', severity: 'CRITICAL' }],
}))

const SEEDED_REQUESTS = Array.from({ length: 12 }, (_, i) => ({
  time: minsAgo(i + 1),
  site: 'app',
  client: ATTACKER,
  method: 'GET',
  host: 'app.example.com',
  path: '/api/crash',
  status: 502,
  by: 'proxy',
  duration: 2.5,
  bytes: 512,
  agent: 'probe-agent/1.0',
}))

test.use({
  fakeFirewallLog: { entries: SEEDED_FW },
  fakeWAFLog: { entries: SEEDED_WAF },
  fakeRequestLog: { entries: SEEDED_REQUESTS },
})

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
        const reply = user.includes('Log analysis digest:')
          ? {
              summary: 'One external scanner probed WAN ports and hit app.',
              anomalies: [
                {
                  source: 'cross-log',
                  title: 'Multi-layer scanner on 203.0.113.42',
                  detail: 'Triggered WAN scanner drops, SQLi WAF blocks, and proxy 502 responses.',
                  evidence: '22 scanner drops, 8 WAF blocks, 12 proxy 502s',
                },
              ],
              trafficSummary: ['Backend behind app returned 502 errors.'],
              recommendations: [
                { kind: 'site', ref: 'app', text: 'Check the upstream pool for app.' },
                { kind: 'waf', ref: 'strict', text: 'Keep strict WAF profile active.' },
              ],
              caveats: ['Firewall system drops are rate-limited at 10 pps.'],
            }
          : { items: [], warnings: [], explanation: 'ok' }
        return json(200, {
          choices: [{ message: { content: JSON.stringify(reply) }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 400, completion_tokens: 90 },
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

async function enableProxyAndInfoLog(page: Page) {
  await reconfigure(page.request, (config) => {
    config.system.logging = { ...config.system.logging, level: 'info' }
    config.services.proxy = {
      enabled: true,
      access: [
        {
          id: 'wan-https',
          enabled: true,
          zone: 'wan',
          ports: ['https'],
          source: {},
          action: 'accept',
        },
      ],
      pools: [{ id: 'pool-app', upstreams: [{ address: '192.0.2.20:8080' }] }],
      wafProfiles: [{ id: 'strict', mode: 'block' }],
      sites: [
        {
          id: 'app',
          enabled: true,
          hosts: ['app.example.com'],
          pool: 'pool-app',
          waf: 'strict',
        },
      ],
    }
  })
}

async function setAssistant(page: Page, logAnalysis: boolean) {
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
      (await (await page.request.get('/api/v1/ai/settings')).json()) as { updated: string }
    ).updated
  }
  const on = await put({
    enabled: true,
    logAnalysis,
    endpoint: `${base}/v1`,
    model: MODEL,
    basedOn: updated,
  })
  expect(on.ok(), await on.text()).toBe(true)
}

test('runs plain and AI log analysis across all three logs, respects roles, and clears cleanly', async ({
  page,
  browser,
  baseURL,
}) => {
  await login(page)
  await enableProxyAndInfoLog(page)
  await setAssistant(page, false)

  // Analyse links exist on Firewall › Log, Reverse Proxy › Events, and Reverse Proxy › Requests.
  await page.goto('/firewall/log')
  const fwAnalyse = page.getByRole('region', { name: 'Log', exact: true }).getByRole('link', {
    name: 'Analyse',
  })
  await expect(fwAnalyse).toHaveAttribute('href', '/diagnostics/log-analysis')

  await page.goto('/services/proxy#events')
  await expect(
    page.getByRole('region', { name: 'Events', exact: true }).getByRole('link', {
      name: 'Analyse',
    }),
  ).toHaveAttribute('href', '/diagnostics/log-analysis')

  await page.goto('/services/proxy#requests')
  await expect(
    page.getByRole('region', { name: 'Requests', exact: true }).getByRole('link', {
      name: 'Analyse',
    }),
  ).toHaveAttribute('href', '/diagnostics/log-analysis')

  // Navigate to Diagnostics › Log Analysis via link click.
  await page
    .getByRole('region', { name: 'Requests', exact: true })
    .getByRole('link', { name: 'Analyse' })
    .click()
  await expect(page).toHaveURL(/\/diagnostics\/log-analysis$/)

  // All 3 sources are enabled and checked by default.
  await expect(page.locator('input[data-source="firewall"]')).toBeChecked()
  await expect(page.locator('input[data-source="waf"]')).toBeChecked()
  await expect(page.locator('input[data-source="requests"]')).toBeChecked()

  // Run plain analysis (sends nothing off router).
  const startCalls = seen.length
  await page.getByRole('button', { name: 'Run analysis' }).click()
  const checked = page.locator('[data-checked]')
  await expect(checked).toContainText('Port sweep detected')
  await expect(checked).toContainText('Reverse proxy 5xx server errors')
  await expect(checked).toContainText('Clients active across multiple log layers')
  await expect(checked).toContainText(ATTACKER)
  expect(seen.slice(startCalls).filter(isChat)).toHaveLength(0)

  // With AI log analysis switch off, admin sees notice linking to System › General.
  const offNotice = page.locator('[data-ai-off-notice]')
  await expect(offNotice).toContainText('AI log analysis is turned off.')
  await expect(offNotice.getByRole('link', { name: 'System › General' })).toBeVisible()

  // Turn on the Analyse logs switch and reload.
  await setAssistant(page, true)
  await page.reload()
  await expect(page.locator('[data-checked]')).toContainText(ATTACKER)

  // Preview outgoing payload sends nothing to the AI endpoint.
  await page.getByRole('button', { name: 'Show what will be sent' }).click()
  await expect(page.locator('#log-analysis-sent-user')).toContainText('Log analysis digest:')
  await expect(page.locator('#log-analysis-sent-user')).toContainText(ATTACKER)
  expect(seen.slice(startCalls).filter(isChat)).toHaveLength(0)

  // Run AI analysis on top of the plain digest.
  await page.getByRole('button', { name: 'Analyse with AI' }).click()
  const modelBox = page.locator('[data-model-box]')
  await expect(modelBox).toContainText('One external scanner probed WAN ports and hit app.')
  await expect(modelBox).toContainText('Multi-layer scanner on 203.0.113.42')
  await expect(modelBox.getByRole('link', { name: 'Site app' })).toHaveAttribute(
    'href',
    '/services/proxy#sites',
  )
  await expect(modelBox.getByRole('link', { name: 'WAF profile strict' })).toHaveAttribute(
    'href',
    '/services/proxy#waf',
  )
  expect(seen.slice(startCalls).filter(isChat)).toHaveLength(1)

  // Create a viewer account and confirm viewer sees kept plain + AI report with no AI settings call.
  const makeViewer = await page.request.post('/api/v1/users', {
    data: { username: 'log-viewer', password: 'viewer-pass-change-me-1', role: 'viewer' },
    headers,
  })
  expect(makeViewer.ok(), await makeViewer.text()).toBe(true)

  const viewerCtx = await browser.newContext({ baseURL })
  try {
    const viewerPage = await viewerCtx.newPage()
    let aiSettingsCalled = false
    viewerPage.on('request', (req) => {
      if (req.url().includes('/api/v1/ai/settings')) aiSettingsCalled = true
    })
    await viewerPage.goto('/login')
    await enterUsername(viewerPage, 'log-viewer')
    await viewerPage.getByLabel('Password', { exact: true }).fill('viewer-pass-change-me-1')
    await viewerPage.getByRole('button', { name: 'Sign in' }).click()
    await viewerPage.waitForURL((u) => !u.pathname.endsWith('/login'))

    await viewerPage.goto('/diagnostics/log-analysis')
    await expect(viewerPage.locator('[data-checked]')).toContainText(ATTACKER)
    await expect(viewerPage.locator('[data-model-box]')).toContainText(
      'One external scanner probed WAN ports and hit app.',
    )
    await expect(viewerPage.getByRole('button', { name: 'Clear' })).toHaveCount(0)
    expect(aiSettingsCalled).toBe(false)
  } finally {
    await viewerCtx.close()
  }

  // Admin clears kept log analyses without clearing underlying logs.
  await page.getByRole('button', { name: 'Clear', exact: true }).click()
  const confirm = page.getByRole('dialog')
  await expect(confirm).toContainText(
    'Every kept log analysis in memory is dropped. The underlying logs are kept.',
  )
  await confirm.getByRole('button', { name: 'Clear', exact: true }).click()
  await expect(confirm).toHaveCount(0)
  await expect(page.locator('[data-checked]')).toHaveCount(0)
  await expect(page.getByText('Pick a time window and press Run analysis')).toBeVisible()

  // Underlying source logs remain intact.
  const srcsAfter = (await (
    await page.request.get('/api/v1/diagnostics/log-analysis/sources')
  ).json()) as { sources: { source: string; held: number }[] }
  for (const name of ['firewall', 'waf', 'requests']) {
    const row = srcsAfter.sources.find((s) => s.source === name)
    expect(row?.held ?? 0).toBeGreaterThan(0)
  }
})
