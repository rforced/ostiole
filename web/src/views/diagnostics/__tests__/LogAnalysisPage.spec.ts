import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError, api } from '@/lib/api'
import type { Analysis, AnalysisEntry, LogAnalysisSourcesReply } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { useConfirmStore } from '@/stores/confirm'
import { configOf, fixture, must, sessionOf } from '@/test/fixtures'
import LogAnalysisPage from '@/views/diagnostics/LogAnalysisPage.vue'

vi.mock('@/lib/api', () => ({
  ApiError: class ApiError extends Error {
    status: number
    issues: unknown[]
    code: string
    retryAfter = 0
    body: unknown = null
    constructor(status: number, message: string, issues: unknown[] = [], code = '') {
      super(message)
      this.status = status
      this.issues = issues
      this.code = code
    }
  },
  api: {
    ai: {
      settings: vi.fn(),
    },
    logAnalysis: {
      list: vi.fn(),
      sources: vi.fn(),
      run: vi.fn(),
      get: vi.fn(),
      outgoing: vi.fn(),
      analyse: vi.fn(),
      clear: vi.fn(),
    },
  },
}))

const RouterLinkStub = {
  props: ['to'],
  template: '<a :href="to"><slot /></a>',
}

function makeSources(over?: Partial<LogAnalysisSourcesReply>): LogAnalysisSourcesReply {
  return {
    inFiles: false,
    sources: [
      { source: 'firewall', available: true, enabled: true, held: 42 },
      { source: 'waf', available: true, enabled: true, held: 8 },
      {
        source: 'requests',
        available: true,
        enabled: false,
        held: 0,
        reason: 'Log level does not record proxy requests (requires Info or Debug).',
      },
    ],
    ...over,
  }
}

function makeAnalysis(over?: Partial<Analysis>): Analysis {
  return fixture<Analysis>({
    id: 'run-1',
    at: '2026-12-24T12:00:00Z',
    from: '2026-12-23T12:00:00Z',
    to: '2026-12-24T12:00:00Z',
    window: '24h',
    by: 'admin',
    level: 'warn',
    sources: [
      {
        source: 'firewall',
        available: true,
        enabled: true,
        included: true,
        scanned: 42,
        sampledCap: true,
      },
      { source: 'waf', available: true, enabled: true, included: true, scanned: 8 },
      { source: 'requests', available: true, enabled: false, included: false },
    ],
    findings: [
      {
        id: 'f-cross_log_actor',
        code: 'cross_log_actor',
        level: 'warn',
        source: 'cross-log',
        title: 'Clients active across multiple log layers',
        detail: '1 address(es) appeared across multiple logs; top 203.0.113.42.',
      },
    ],
    firewall: {
      total: 42,
      allowed: 2,
      blocked: 40,
      topBlockedSources: [
        {
          ip: '203.0.113.42',
          scope: 'public',
          count: 40,
          distinctPorts: 15,
          topKinds: ['protect-scanner'],
        },
      ],
    },
    waf: {
      total: 8,
      blocked: 8,
      wouldBlock: 0,
      matched: 0,
      bySite: [
        {
          site: 'app',
          wafMode: 'block',
          wafProfile: 'strict',
          blocked: 8,
          wouldBlock: 0,
          matched: 0,
          distinctClients: 1,
        },
      ],
    },
    correlations: {
      sharedActors: [
        { ip: '203.0.113.42', scope: 'public', fwBlocked: 40, wafBlocked: 8, sites: ['app'] },
      ],
    },
    context: { timezone: 'UTC' },
    ...over,
  })
}

function makeEntry(over?: Partial<AnalysisEntry>): AnalysisEntry {
  return fixture<AnalysisEntry>({
    id: 'run-1',
    at: '2026-12-24T12:00:00Z',
    from: '2026-12-23T12:00:00Z',
    to: '2026-12-24T12:00:00Z',
    window: '24h',
    level: 'warn',
    sources: ['firewall', 'waf'],
    findingCount: 1,
    analysed: false,
    ...over,
  })
}

function mountPage() {
  return mount(LogAnalysisPage, {
    global: { stubs: { RouterLink: RouterLinkStub } },
  })
}

describe('LogAnalysisPage', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    const config = useConfigStore()
    const cfg = configOf({
      services: {
        proxy: {
          enabled: true,
          sites: [
            { id: 'app', enabled: true, hosts: ['app.example.com'], pool: 'p1', waf: 'strict' },
          ],
          wafProfiles: [{ id: 'strict', mode: 'block' }],
        },
      },
    })
    config.replaceDraft(cfg)
    config.saved = structuredClone(cfg)
    vi.mocked(api.logAnalysis.sources).mockResolvedValue(makeSources())
    vi.mocked(api.logAnalysis.list).mockResolvedValue([])
    vi.mocked(api.ai.settings).mockResolvedValue({
      enabled: true,
      ready: true,
      model: 'acme/model-a',
      host: 'ai.example.com',
      logAnalysisReady: true,
    })
  })

  it('loads sources, disables unavailable ones, runs plain analysis, and displays findings', async () => {
    useAuthStore().user = sessionOf({ username: 'admin', role: 'admin' })
    const an = makeAnalysis()
    vi.mocked(api.logAnalysis.run).mockResolvedValue(an)
    vi.mocked(api.logAnalysis.list).mockResolvedValueOnce([]).mockResolvedValueOnce([makeEntry()])

    const w = mountPage()
    await flushPromises()

    expect(w.get<HTMLInputElement>('input[data-source="firewall"]').element.checked).toBe(true)
    expect(w.get<HTMLInputElement>('input[data-source="waf"]').element.checked).toBe(true)
    expect(w.get<HTMLInputElement>('input[data-source="requests"]').element.disabled).toBe(true)
    expect(w.text()).toContain('Log level does not record proxy requests')
    // Clear button hidden while entries is empty.
    expect(w.findAll('button').some((b) => b.text() === 'Clear')).toBe(false)

    await must(w.findAll('button').find((b) => b.text() === 'Run analysis')).trigger('click')
    await flushPromises()

    expect(api.logAnalysis.run).toHaveBeenCalledWith(
      {
        window: '24h',
        sources: ['firewall', 'waf'],
      },
      expect.any(AbortSignal),
    )
    expect(w.get('[data-checked]').text()).toContain('Clients active across multiple log layers')
    expect(w.text()).toContain('203.0.113.42')
    // Clear button now visible for admin.
    expect(w.findAll('button').some((b) => b.text() === 'Clear')).toBe(true)
  })

  it('keeps viewer out of AI settings and off-state notice while showing kept plain and AI results', async () => {
    useAuthStore().user = sessionOf({ username: 'viewer', role: 'viewer' })
    const an = makeAnalysis({
      by: '',
      ai: {
        state: 'ok',
        model: 'acme/model-a',
        at: '2026-12-24T12:01:00Z',
        summary: 'Scanner hit WAN and app.',
        anomalies: [
          { source: 'cross-log', title: 'Multi-layer scanner', detail: 'Hit FW and WAF.' },
        ],
        recommendations: [{ kind: 'site', ref: 'app', text: 'Inspect app backend.' }],
      },
    })
    vi.mocked(api.logAnalysis.list).mockResolvedValue([makeEntry({ analysed: true })])
    vi.mocked(api.logAnalysis.get).mockResolvedValue(an)

    const w = mountPage()
    await flushPromises()

    expect(api.ai.settings).not.toHaveBeenCalled()
    expect(w.find('[data-ai-off-notice]').exists()).toBe(false)
    expect(w.findAll('button').some((b) => b.text() === 'Clear')).toBe(false)
    expect(w.get('[data-model-box]').text()).toContain('Scanner hit WAN and app.')
    // Model source badge is neutral .badge only (never badge-warn or badge-bad).
    const anomalyBadge = w.get('[data-model-anomaly] .badge')
    expect(anomalyBadge.classes()).not.toContain('badge-warn')
    expect(anomalyBadge.classes()).not.toContain('badge-bad')
  })

  it('links off-state notice to System › General for admins only, plain text for operators', async () => {
    vi.mocked(api.ai.settings).mockResolvedValue({
      enabled: true,
      ready: true,
      model: 'acme/model-a',
      host: 'ai.example.com',
      logAnalysisReady: false,
    })
    vi.mocked(api.logAnalysis.list).mockResolvedValue([makeEntry()])
    vi.mocked(api.logAnalysis.get).mockResolvedValue(makeAnalysis())

    useAuthStore().user = sessionOf({ username: 'op', role: 'operator' })
    let w = mountPage()
    await flushPromises()
    expect(w.get('[data-ai-off-notice]').text()).toContain(
      'An administrator can turn it on under System › General.',
    )
    expect(w.get('[data-ai-off-notice]').find('a[href="/system/general"]').exists()).toBe(false)
    // Operator sees Clear greyed out.
    const opClear = must(w.findAll('button').find((b) => b.text() === 'Clear'))
    expect(opClear.attributes('disabled')).toBeDefined()

    useAuthStore().user = sessionOf({ username: 'admin', role: 'admin' })
    w = mountPage()
    await flushPromises()
    expect(w.get('[data-ai-off-notice]').attributes('role')).toBe('note')
    expect(w.get('[data-ai-off-notice]').find('a[href="/system/general"]').exists()).toBe(true)
  })

  it('previews outgoing text, recovers from stale_preview, renders AI report with ref links, and clears', async () => {
    useAuthStore().user = sessionOf({ username: 'admin', role: 'admin' })
    const an = makeAnalysis()
    vi.mocked(api.logAnalysis.list).mockResolvedValue([makeEntry()])
    vi.mocked(api.logAnalysis.get).mockResolvedValue(an)
    vi.mocked(api.logAnalysis.outgoing).mockResolvedValue({
      system: 'System rules',
      user: 'Log analysis digest: {}',
      hash: 'hash-1',
      truncated: false,
    })
    const staleErr = new ApiError(409, 'changed', [], 'stale_preview')
    staleErr.body = {
      code: 'stale_preview',
      error: 'changed',
      preview: { system: 'System v2', user: 'Digest v2', hash: 'hash-2', truncated: true },
    }
    vi.mocked(api.logAnalysis.analyse)
      .mockRejectedValueOnce(staleErr)
      .mockResolvedValueOnce(
        makeAnalysis({
          ai: {
            state: 'ok',
            model: 'acme/model-a',
            at: '2026-12-24T12:02:00Z',
            summary: 'One coordinated scan.',
            anomalies: [{ source: 'waf', title: 'SQLi probe', detail: 'Blocked by strict.' }],
            recommendations: [
              { kind: 'site', ref: 'app', text: 'Monitor app traffic.' },
              { kind: 'waf', ref: 'strict', text: 'Keep strict active.' },
            ],
            usage: { in: 500, out: 120 },
          },
        }),
      )
    vi.mocked(api.logAnalysis.clear).mockResolvedValue({ cleared: true })

    const w = mountPage()
    await flushPromises()

    await must(w.findAll('button').find((b) => b.text() === 'Show what will be sent')).trigger(
      'click',
    )
    await flushPromises()
    expect(w.get('#log-analysis-sent-system').text()).toBe('System rules')

    // First Analyse with AI hits stale_preview and updates preview; Hide it clears stale notice.
    await must(w.findAll('button').find((b) => b.text() === 'Analyse with AI')).trigger('click')
    await flushPromises()
    expect(w.text()).toContain('What would be sent changed since you read it.')
    expect(w.get('#log-analysis-sent-system').text()).toBe('System v2')
    await must(w.findAll('button').find((b) => b.text() === 'Hide it')).trigger('click')
    expect(w.text()).not.toContain('What would be sent changed since you read it.')
    // Re-open preview for hash-2 and run Analyse with AI.
    vi.mocked(api.logAnalysis.outgoing).mockResolvedValueOnce({
      system: 'System v2',
      user: 'Digest v2',
      hash: 'hash-2',
      truncated: true,
    })
    await must(w.findAll('button').find((b) => b.text() === 'Show what will be sent')).trigger(
      'click',
    )
    await flushPromises()

    // Second click uses hash-2 and renders From the Model + clickable site/waf refs.
    await must(w.findAll('button').find((b) => b.text() === 'Analyse with AI')).trigger('click')
    await flushPromises()
    expect(api.logAnalysis.analyse).toHaveBeenLastCalledWith(
      'run-1',
      'hash-2',
      expect.any(AbortSignal),
    )
    expect(w.get('[data-model-box]').text()).toContain('One coordinated scan.')
    expect(w.find('a[href="/services/proxy#sites"]').text()).toBe('Site app')
    expect(w.find('a[href="/services/proxy#waf"]').text()).toBe('WAF profile strict')

    // Clear uses explicit memory-only description and empties kept analyses.
    const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    await must(w.findAll('button').find((b) => b.text() === 'Clear')).trigger('click')
    await flushPromises()
    expect(ask).toHaveBeenCalledWith(
      expect.objectContaining({
        question: 'Clear the log analysis?',
        description: 'Every kept log analysis in memory is dropped. The underlying logs are kept.',
      }),
    )
    expect(api.logAnalysis.clear).toHaveBeenCalledOnce()
    expect(w.find('[data-checked]').exists()).toBe(false)
  })

  it('lets a viewer switch back to a sole kept run and avoids empty AI/source copy', async () => {
    useAuthStore().user = sessionOf({ username: 'viewer', role: 'viewer' })
    const kept = makeAnalysis({
      id: 'kept-1',
      requests: {
        total: 5,
        status2xx: 0,
        status3xx: 0,
        status4xx: 5,
        status5xx: 0,
        bySite: 0,
        byWaf: 0,
        byProxy: 5,
        bytesTotal: 0,
        unmatchedHosts: [{ key: 'bogus.example.net', count: 5 }],
      },
    })
    const unkept = makeAnalysis({ id: 'viewer-temp' })
    vi.mocked(api.logAnalysis.list).mockResolvedValue([makeEntry({ id: 'kept-1' })])
    vi.mocked(api.logAnalysis.get).mockResolvedValue(kept)
    vi.mocked(api.logAnalysis.run).mockResolvedValue(unkept)

    const w = mountPage()
    await flushPromises()
    // Unmatched-host requests have req.total > 0 and no req.sites: must NOT show "No proxy requests in window."
    expect(w.text()).not.toContain('No proxy requests in window.')
    expect(w.text()).toContain('bogus.example.net')
    expect(w.find('#log-analysis-recent').exists()).toBe(false)

    // After viewer runs an unkept analysis, Recent runs appears so viewer can switch back to kept-1.
    await must(w.findAll('button').find((b) => b.text() === 'Run analysis')).trigger('click')
    await flushPromises()
    expect(w.find('#log-analysis-recent').exists()).toBe(true)
    expect(w.get('#log-analysis-recent').text()).toContain('Current run (not kept)')

    // Switching to a deleted run shows mapped 404 message and clears when a subsequent run succeeds.
    vi.mocked(api.logAnalysis.get).mockRejectedValueOnce(new ApiError(404, 'raw not found'))
    await w.get('#log-analysis-recent').setValue('kept-1')
    await flushPromises()
    expect(w.text()).toContain('That log analysis is no longer kept.')
    await must(w.findAll('button').find((b) => b.text() === 'Run analysis')).trigger('click')
    await flushPromises()
    expect(w.text()).not.toContain('That log analysis is no longer kept.')
  })

  it('hides empty AI Report card while ai.settings is null', async () => {
    useAuthStore().user = sessionOf({ username: 'admin', role: 'admin' })
    vi.mocked(api.ai.settings).mockRejectedValueOnce(new Error('network'))
    vi.mocked(api.logAnalysis.list).mockResolvedValue([makeEntry()])
    vi.mocked(api.logAnalysis.get).mockResolvedValue(makeAnalysis())

    const w = mountPage()
    await flushPromises()
    expect(w.text()).not.toContain('AI Report')
  })
})
