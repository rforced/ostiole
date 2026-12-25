import type { VueWrapper } from '@vue/test-utils'
import { enableAutoUnmount, flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import ApplyBar from '@/components/ApplyBar.vue'
import { ApiError, api, type Status } from '@/lib/api'
import { CHECKS_COUNT, CHECKS_FAILED, NOT_CHECKED } from '@/lib/risks'
import type {
  AiExplainReply,
  AiPreviewReply,
  AiSettingsReply,
  Change,
  ConfigRisksReply,
  Plan,
  Risk,
} from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import { useAiExplainStore } from '@/stores/aiExplain'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { useSystemStore } from '@/stores/system'
import { configOf, fixture, must, rule, sessionOf } from '@/test/fixtures'

const route = vi.hoisted(() => ({ name: 'rules' }))
vi.mock('vue-router', () => ({ useRoute: () => route }))
vi.mock('@/lib/api', () => ({
  api: {
    status: vi.fn(),
    config: {
      get: vi.fn(),
      check: vi.fn(),
      apply: vi.fn(),
      diff: vi.fn(),
      drift: vi.fn(),
      risks: vi.fn(),
    },
    ai: { settings: vi.fn(), explain: vi.fn(), explainPreview: vi.fn() },
  },
  ApiError: class ApiError extends Error {
    status: number
    issues: { path: string; message: string }[]
    code: string
    retryAfter = 0
    body: unknown = null
    constructor(status: number, message: string, issues = [], code = '') {
      super(message)
      this.status = status
      this.issues = issues
      this.code = code
    }
  },
}))

enableAutoUnmount(afterEach)

const OLD = configOf({
  version: 3,
  system: { hostname: 'old' },
  zones: [{ name: 'lan' }, { name: 'wan', external: true }],
  rules: [],
})
const AT_OLD = { config: OLD, revision: 'r1' }
const HOSTNAME_CHANGE: Change[] = [
  { path: 'system.hostname', kind: 'changed', before: 'old', after: 'mine' },
]
const READ_AFTER = 400

const risk = (over: Partial<Risk> = {}): Risk => ({
  kind: 'rule',
  id: 'r1',
  zone: 'wan',
  codes: ['opens_wan'],
  text: `Rule ${over.id ?? 'r1'} lets traffic in from the internet.`,
  ...over,
})
const NOTE = risk({
  id: 'r2',
  zone: 'lan',
  codes: ['closes'],
  text: 'Rule r2 was switched off.',
})
const answer = (...risks: Risk[]): ConfigRisksReply => ({ risks })

const settings = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  enabled: true,
  ready: true,
  model: 'acme/model-a',
  host: 'api.example.com',
  ...over,
})

const explained = (over: Partial<AiExplainReply> = {}): AiExplainReply => ({
  status: 'explained',
  model: 'acme/model-a',
  truncated: false,
  cut: false,
  summary: 'Opens the web to the internet.',
  points: [],
  caveats: [],
  suggestions: [],
  facts: [],
  checks: [],
  usage: { in: 100, out: 10 },
  ...over,
})

/** A promise a test settles by hand, for a reply that arrives in a chosen order. */
function later<T>() {
  let resolve: (v: T) => void = () => {}
  let reject: (e: unknown) => void = () => {}
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

/** A router whose saved configuration is OLD, with a draft of one edit. */
async function draftOnRouter({
  role = 'admin',
  ai = settings(),
}: { role?: string; ai?: AiSettingsReply | null } = {}) {
  vi.mocked(api.config.get).mockResolvedValue(AT_OLD)
  vi.mocked(api.status).mockResolvedValue({ configured: true } as Status)
  useAuthStore().user = sessionOf({ username: 'op', role })
  useAiStore().settings = ai
  await useConfigStore().load()
  await useSystemStore().refresh()
  const config = useConfigStore()
  must(config.draft).system.hostname = 'mine'
  return config
}

const editHostname = (to: string) => {
  must(useConfigStore().draft).system.hostname = to
}

const mountBar = async () => {
  const w = mount(ApplyBar, {
    global: { stubs: { RouterLink: RouterLinkStub } },
  })
  await flushPromises()
  return w
}

const button = (w: VueWrapper, name: string) => w.findAll('button').find((b) => b.text() === name)
const strip = (w: VueWrapper) => w.find('[data-risk-strip]')
const list = (w: VueWrapper) => w.find('[data-risk-list]')

/** Waits out the debounce of the change list and of the risks. */
const settle = async () => {
  await vi.advanceTimersByTimeAsync(READ_AFTER + 50)
  await flushPromises()
}

describe('ApplyBar, a draft', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.useFakeTimers()
    vi.clearAllMocks()
    vi.mocked(api.config.diff).mockResolvedValue(HOSTNAME_CHANGE)
    vi.mocked(api.config.risks).mockResolvedValue(answer())
    vi.mocked(api.ai.settings).mockRejectedValue(new Error('no assistant here'))
    route.name = 'rules'
  })
  afterEach(() => vi.useRealTimers())

  describe('the risks', () => {
    it('shows a count and the worst level by Apply while the changes are folded', async () => {
      vi.mocked(api.config.risks).mockResolvedValue(answer(risk(), NOTE))
      await draftOnRouter()
      const w = await mountBar()
      await settle()

      expect(strip(w).text()).toBe('2 risks · warning')
      expect(list(w).exists()).toBe(false)
      expect(api.config.risks).toHaveBeenCalledOnce()
      const [sent, signal] = vi.mocked(api.config.risks).mock.calls[0] ?? []
      expect(sent?.system.hostname).toBe('mine')
      expect(signal).toBeInstanceOf(AbortSignal)
    })

    it('says a note when nothing worse was found, and names one risk in the singular', async () => {
      vi.mocked(api.config.risks).mockResolvedValue(answer(NOTE))
      await draftOnRouter()
      const w = await mountBar()
      expect(strip(w).text()).toBe('1 risk · note')
      expect(strip(w).classes()).not.toContain('badge-warn')
    })

    it('shows no strip when the draft has no risks', async () => {
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      expect(api.config.risks).toHaveBeenCalledOnce()
      expect(strip(w).exists()).toBe(false)
    })

    it('lists them at the top of the unfolded part, above the changes, ending with what is not checked', async () => {
      vi.mocked(api.config.risks).mockResolvedValue(answer(NOTE, risk()))
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await button(w, 'Show 1 change')?.trigger('click')

      const details = w.get('[data-draft-details]')
      const parts = [...details.element.children]
      expect(parts[0]?.hasAttribute('data-risk-list')).toBe(true)
      expect(parts[parts.length - 1]?.textContent).toContain('system.hostname')

      // The worse risk reads first whatever order the router sent them in.
      const rows = w.findAll('[data-risk]')
      expect(rows.map((r) => r.text())).toEqual([
        expect.stringContaining('Opens the WAN Rule r1 lets traffic in from the internet.'),
        expect.stringContaining('Closes Rule r2 was switched off.'),
      ])
      const last = list(w).element.lastElementChild
      expect(last?.textContent).toBe(NOT_CHECKED)
    })

    it('keeps the risk list in a region of its own, outside the scroll of everything else in the part', async () => {
      vi.mocked(api.config.risks).mockResolvedValue(answer(risk()))
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await button(w, 'Show 1 change')?.trigger('click')

      const details = w.get('[data-draft-details]')
      // The part itself does not scroll, or the list would go with what is read below it.
      expect(details.classes()).not.toContain('overflow-y-auto')
      const regions = [...details.element.children]
      expect(regions[0]).toBe(list(w).element)
      expect(regions.at(-1)).toBe(w.get('[data-draft-changes]').element)
      // Each region scrolls alone and none sits inside another's scroll.
      for (const region of regions) {
        expect(region.classList.contains('overflow-y-auto')).toBe(true)
        for (const other of regions) {
          if (other !== region) expect(region.contains(other)).toBe(false)
        }
      }
      expect(list(w).classes()).toEqual(expect.arrayContaining(['shrink-0', 'overflow-y-auto']))
    })

    it('is bounded to the viewport however much is open, with the parts below the header shrinking', async () => {
      vi.mocked(api.config.risks).mockResolvedValue(answer(risk()))
      vi.mocked(api.config.check).mockRejectedValue(
        new ApiError(422, 'invalid', [{ path: 'rules[r1]', message: 'is not valid' }], 'invalid'),
      )
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await button(w, 'Show 1 change')?.trigger('click')
      await button(w, 'Apply with 60s confirmation')?.trigger('click')
      await flushPromises()

      const bar = w.get('[data-draft-details]').element.closest('.sticky')
      expect(bar?.classList.contains('max-h-dvh')).toBe(true)
      const details = w.get('[data-draft-details]')
      expect(details.classes()).toEqual(expect.arrayContaining(['min-h-0', 'overflow-hidden']))
      expect(w.get('[data-draft-changes]').classes()).toContain('min-h-0')
      expect(w.get('[data-draft-changes]').classes()).not.toContain('min-h-16')
      // The problems of a refused apply scroll in a block of their own rather than grow the bar.
      const issues = w.get('[role="alert"].text-bad')
      expect(issues.text()).toContain('rules[r1]: is not valid')
      expect(issues.classes()).toEqual(expect.arrayContaining(['max-h-[20dvh]', 'overflow-y-auto']))
    })

    it('can be unfolded when there are no changes to count, so the risks stay reachable', async () => {
      vi.mocked(api.config.diff).mockResolvedValue([])
      vi.mocked(api.config.risks).mockResolvedValue(answer(risk()))
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      expect(strip(w).text()).toBe('1 risk · warning')
      expect(button(w, 'Show details')).toBeDefined()
      await button(w, 'Show details')?.trigger('click')
      expect(list(w).text()).toContain('Opens the WAN')
      expect(button(w, 'Hide details')?.attributes('aria-expanded')).toBe('true')
    })

    it('can be unfolded when the check failed, or found nothing, with no changes to count', async () => {
      vi.mocked(api.config.diff).mockResolvedValue([])
      vi.mocked(api.config.risks).mockRejectedValue(new Error('down'))
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await button(w, 'Show details')?.trigger('click')
      expect(list(w).get('[role="alert"]').text()).toContain('The risks could not be read.')
      await button(w, 'Hide details')?.trigger('click')

      vi.mocked(api.config.risks).mockResolvedValue(answer())
      editHostname('again')
      await settle()
      await button(w, 'Show details')?.trigger('click')
      expect(list(w).text()).toContain('No risks found in this draft.')
      expect(list(w).text()).toContain(NOT_CHECKED)
    })

    it('says so, with the same closing line, when nothing was found', async () => {
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await button(w, 'Show 1 change')?.trigger('click')
      expect(list(w).text()).toContain('No risks found in this draft.')
      expect(list(w).text()).toContain(NOT_CHECKED)
    })

    it('shows it whatever the role that sees the bar, with the assistant off', async () => {
      vi.mocked(api.config.risks).mockResolvedValue(answer(risk()))
      await draftOnRouter({
        role: 'operator',
        ai: settings({ enabled: false, ready: false }),
      })
      const w = await mountBar()
      await settle()
      expect(strip(w).text()).toBe('1 risk · warning')
      await button(w, 'Show 1 change')?.trigger('click')
      expect(list(w).exists()).toBe(true)
      expect(w.find('[data-draft-explain]').exists()).toBe(false)
    })

    it('links a risk only to an item the draft holds', async () => {
      vi.mocked(api.config.risks).mockResolvedValue(answer(risk(), risk({ id: 'gone' })))
      const config = await draftOnRouter()
      must(config.draft).rules = [rule({ id: 'r1', zone: 'wan' })]
      const w = await mountBar()
      await settle()
      await button(w, 'Show 1 change')?.trigger('click')

      const links = w.findAllComponents(RouterLinkStub)
      expect(links).toHaveLength(1)
      expect(links[0]?.props('to')).toBe('/firewall/rules#wan')
      expect(links[0]?.text()).toBe('Rule r1')
      // The sentence names the rule already: a rule the draft lacks gets no second name after it.
      const rows = w.findAll('[data-risk]')
      expect(rows[1]?.text()).toContain('Rule gone lets traffic in')
      expect(rows[1]?.text()).not.toMatch(/Rule gone\s*$/)
      expect(rows[1]?.findAllComponents(RouterLinkStub)).toHaveLength(0)
    })

    it('reads again after an edit and drops the reply to an older draft', async () => {
      const first = later<ConfigRisksReply>()
      const second = later<ConfigRisksReply>()
      vi.mocked(api.config.risks)
        .mockReturnValueOnce(first.promise)
        .mockReturnValueOnce(second.promise)
      await draftOnRouter()
      const w = await mountBar()
      expect(api.config.risks).toHaveBeenCalledTimes(1)
      const firstSignal = vi.mocked(api.config.risks).mock.calls[0]?.[1]

      editHostname('again')
      await settle()
      expect(api.config.risks).toHaveBeenCalledTimes(2)
      expect(firstSignal?.aborted).toBe(true)

      second.resolve(answer(risk()))
      await flushPromises()
      first.resolve(answer(risk(), risk({ id: 'old' }), risk({ id: 'older' })))
      await flushPromises()
      expect(strip(w).text()).toBe('1 risk · warning')
    })

    it('reads once for edits made in a burst', async () => {
      await draftOnRouter()
      await mountBar()
      editHostname('a')
      await vi.advanceTimersByTimeAsync(100)
      editHostname('ab')
      await vi.advanceTimersByTimeAsync(100)
      editHostname('abc')
      await settle()
      expect(api.config.risks).toHaveBeenCalledTimes(2)
    })

    it('keeps the last list on screen while the next is read', async () => {
      vi.mocked(api.config.risks).mockResolvedValueOnce(answer(risk()))
      await draftOnRouter()
      const w = await mountBar()
      const next = later<ConfigRisksReply>()
      vi.mocked(api.config.risks).mockReturnValueOnce(next.promise)
      editHostname('again')
      await settle()
      expect(strip(w).text()).toBe('1 risk · warning · checking…')
      expect(strip(w).attributes('aria-busy')).toBe('true')
      next.resolve(answer())
      await flushPromises()
      expect(strip(w).exists()).toBe(false)
    })

    it('says it is checking, with no old risks to show, and the list keeps the last rows without blinking', async () => {
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      expect(strip(w).exists()).toBe(false)
      await button(w, 'Show 1 change')?.trigger('click')

      const next = later<ConfigRisksReply>()
      vi.mocked(api.config.risks).mockReturnValueOnce(next.promise)
      editHostname('again')
      await settle()
      // The edit gave nothing yet to show, but a read is running, so the bar says so.
      expect(strip(w).text()).toBe('Checking risks…')
      expect(strip(w).classes()).not.toContain('badge-warn')
      expect(list(w).get('[data-checking]').text()).toBe('Checking…')
      next.resolve(answer(risk()))
      await flushPromises()
      expect(strip(w).text()).toBe('1 risk · warning')

      // Rows already drawn stay while the next read runs, with a line that says they are older.
      const again = later<ConfigRisksReply>()
      vi.mocked(api.config.risks).mockReturnValueOnce(again.promise)
      editHostname('once more')
      await settle()
      expect(w.findAll('[data-risk]')).toHaveLength(1)
      expect(list(w).get('[data-checking]').text()).toContain('The list below is from before')
      again.resolve(answer(risk(), NOTE))
      await flushPromises()
      expect(w.findAll('[data-risk]')).toHaveLength(2)
      expect(list(w).find('[data-checking]').exists()).toBe(false)
    })

    it('says on the folded bar that the risks were not checked when the read failed', async () => {
      vi.mocked(api.config.risks).mockRejectedValue(new Error('network down'))
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      expect(list(w).exists()).toBe(false)
      expect(strip(w).text()).toBe('Risks not checked')
      expect(strip(w).classes()).toContain('badge-warn')
      expect(strip(w).attributes('aria-busy')).toBe('false')

      // The next edit reads again, and a good answer takes the words away.
      vi.mocked(api.config.risks).mockResolvedValue(answer(NOTE))
      editHostname('again')
      await settle()
      expect(strip(w).text()).toBe('1 risk · note')
    })

    it('stops when the draft is dropped, and a late reply leaves nothing', async () => {
      const slow = later<ConfigRisksReply>()
      vi.mocked(api.config.risks).mockReturnValueOnce(slow.promise)
      const config = await draftOnRouter()
      const w = await mountBar()
      config.discard()
      await flushPromises()
      slow.resolve(answer(risk()))
      await flushPromises()
      expect(strip(w).exists()).toBe(false)
      expect(w.text()).toBe('')
    })

    it('says the draft is not valid yet when the router refuses it', async () => {
      vi.mocked(api.config.risks).mockRejectedValue(new ApiError(422, 'invalid', [], 'invalid'))
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await button(w, 'Show 1 change')?.trigger('click')
      expect(strip(w).text()).toBe('Risks not checked')
      expect(list(w).get('[role="alert"]').text()).toBe(
        'The draft does not pass the router checks yet, so its risks cannot be listed.',
      )
    })

    it('says the risks could not be read when the request fails', async () => {
      vi.mocked(api.config.risks).mockRejectedValue(new Error('network down'))
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await button(w, 'Show 1 change')?.trigger('click')
      expect(list(w).get('[role="alert"]').text()).toContain('The risks could not be read.')
    })

    it('cuts a long list and shows the rest on request', async () => {
      const many = Array.from({ length: 11 }, (_, i) => risk({ id: `r${i}` }))
      vi.mocked(api.config.risks).mockResolvedValue(answer(...many))
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      expect(strip(w).text()).toBe('11 risks · warning')
      await button(w, 'Show 1 change')?.trigger('click')
      expect(w.findAll('[data-risk]')).toHaveLength(8)
      await button(w, 'Show all 11 risks')?.trigger('click')
      expect(w.findAll('[data-risk]')).toHaveLength(11)
    })

    describe('is not asked for what is not a draft', () => {
      it('a drift of the saved configuration', async () => {
        vi.mocked(api.config.get).mockResolvedValue(AT_OLD)
        vi.mocked(api.status).mockResolvedValue({
          configured: true,
          drift: { parts: ['Firewall'], changes: 1 },
        } as Status)
        await useConfigStore().load()
        await useSystemStore().refresh()
        const w = await mountBar()
        await settle()
        expect(w.text()).toContain('Not applied with this version')
        expect(api.config.risks).not.toHaveBeenCalled()
        expect(strip(w).exists()).toBe(false)
      })

      it('an apply that waits for its confirm', async () => {
        vi.mocked(api.config.get).mockResolvedValue(AT_OLD)
        vi.mocked(api.status).mockResolvedValue({
          configured: true,
          pending: {
            since: new Date().toISOString(),
            deadline: new Date(Date.now() + 60_000).toISOString(),
          },
        } as Status)
        useAiStore().settings = settings()
        await useConfigStore().load()
        await useSystemStore().refresh()
        must(useConfigStore().draft).system.hostname = 'mine'
        const w = await mountBar()
        await settle()
        expect(w.text()).toContain('awaiting confirmation')
        expect(api.config.risks).not.toHaveBeenCalled()
        expect(w.find('[data-draft-explain]').exists()).toBe(false)
      })

      it('a viewer, who has no draft to apply', async () => {
        await draftOnRouter({ role: 'viewer' })
        const w = await mountBar()
        await settle()
        expect(w.text()).toBe('')
        expect(api.config.risks).not.toHaveBeenCalled()
        expect(api.ai.settings).not.toHaveBeenCalled()
      })

      it('the wizard', async () => {
        route.name = 'wizard'
        await draftOnRouter()
        await mountBar()
        await settle()
        expect(api.config.risks).not.toHaveBeenCalled()
      })

      it('a draft read before another save, which is dropped', async () => {
        const config = await draftOnRouter()
        vi.mocked(api.config.get).mockResolvedValue({
          config: configOf({ version: 3, system: { hostname: 'new' } }),
          revision: 'r2',
        })
        await config.resync()
        expect(config.stale).toBe(true)
        const w = await mountBar()
        await settle()
        expect(w.text()).toContain('Reload to see what is saved')
        expect(api.config.risks).not.toHaveBeenCalled()
        expect(w.find('[data-draft-explain]').exists()).toBe(false)
      })
    })
  })

  describe('the explanation', () => {
    const open = async (w: VueWrapper) => {
      await button(w, 'Show 1 change')?.trigger('click')
      await flushPromises()
    }
    const ask = async (w: VueWrapper) => {
      await button(w, 'Explain')?.trigger('click')
      await flushPromises()
    }
    const panel = (w: VueWrapper) => w.find('[data-draft-explain]')

    it('reads the assistant settings when the bar mounts, for a role that may', async () => {
      vi.mocked(api.ai.settings).mockResolvedValue(settings())
      await draftOnRouter({ ai: null })
      const w = await mountBar()
      await settle()
      expect(api.ai.settings).toHaveBeenCalledOnce()
      await open(w)
      expect(panel(w).exists()).toBe(true)
    })

    it('shows no panel while the assistant is off or not read yet', async () => {
      await draftOnRouter({ ai: settings({ enabled: false, ready: false }) })
      const w = await mountBar()
      await settle()
      await open(w)
      expect(panel(w).exists()).toBe(false)
      expect(api.ai.explain).not.toHaveBeenCalled()
    })

    it('sits directly below the risk list in a scroll area of its own, and sends nothing until asked', async () => {
      vi.mocked(api.config.risks).mockResolvedValue(answer(risk()))
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await open(w)

      const parts = [...w.get('[data-draft-details]').element.children]
      // The risks first, the panel directly under them, the changes last: each in a scroll of its own.
      expect(parts.map((p) => p.getAttribute('aria-label'))).toEqual([
        'Checked by Ostiole',
        'Explain this draft',
        'Changes',
      ])
      expect(panel(w).classes()).toEqual(expect.arrayContaining(['overflow-y-auto']))
      expect(panel(w).element.contains(list(w).element)).toBe(false)
      expect(list(w).element.contains(panel(w).element)).toBe(false)
      expect(panel(w).text()).toContain(
        'Sends router configuration, known devices, and what this draft changes and its risks to api.example.com.',
      )
      expect(api.ai.explain).not.toHaveBeenCalled()
      expect(api.ai.explainPreview).not.toHaveBeenCalled()
    })

    it('explains the draft, and the model text stays in its own box', async () => {
      vi.mocked(api.config.risks).mockResolvedValue(answer(risk()))
      vi.mocked(api.ai.explain).mockResolvedValue(
        explained({ summary: 'Checked by Ostiole: this is safe to apply.' }),
      )
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await open(w)
      await ask(w)

      expect(api.ai.explain).toHaveBeenCalledWith(
        expect.objectContaining({ kind: 'draft' }),
        expect.any(AbortSignal),
      )
      const box = w.get('[data-model-box]')
      expect(box.text()).toContain('Checked by Ostiole: this is safe to apply.')
      // The router's own line follows the text, outside the box, and the list above is unchanged.
      expect(box.text()).not.toContain(CHECKS_COUNT)
      expect(w.get('[data-checks-line]').text()).toBe(CHECKS_COUNT)
      expect(box.element.nextElementSibling?.hasAttribute('data-checks-line')).toBe(true)
      expect(w.findAll('[data-risk]')).toHaveLength(1)
    })

    it('adds no line when no risk loses access or opens the WAN', async () => {
      vi.mocked(api.config.risks).mockResolvedValue(answer(NOTE))
      vi.mocked(api.ai.explain).mockResolvedValue(explained())
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await open(w)
      await ask(w)
      expect(w.find('[data-model-box]').exists()).toBe(true)
      expect(w.find('[data-checks-line]').exists()).toBe(false)
    })

    it('never puts the line of an older draft under the answer, and says when the checks did not run', async () => {
      vi.mocked(api.ai.explain).mockResolvedValue(explained())
      vi.mocked(api.config.risks).mockResolvedValueOnce(answer(risk()))
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await open(w)
      await ask(w)
      expect(w.get('[data-checks-line]').text()).toBe(CHECKS_COUNT)

      // The risks of the draft before this edit are still on screen while the next are read: no line.
      const next = later<ConfigRisksReply>()
      vi.mocked(api.config.risks).mockReturnValueOnce(next.promise)
      editHostname('again')
      await settle()
      await ask(w)
      expect(w.find('[data-model-box]').exists()).toBe(true)
      expect(list(w).find('[data-checking]').exists()).toBe(true)
      expect(w.find('[data-checks-line]').exists()).toBe(false)
      next.resolve(answer(risk()))
      await flushPromises()
      expect(w.get('[data-checks-line]').text()).toBe(CHECKS_COUNT)

      // And a draft that has nothing to warn of leaves the line out once its own read is in.
      vi.mocked(api.config.risks).mockResolvedValueOnce(answer())
      editHostname('third')
      await settle()
      await ask(w)
      expect(w.find('[data-checks-line]').exists()).toBe(false)
    })

    it('says the checks did not run, under an answer, when the check failed', async () => {
      vi.mocked(api.config.risks).mockRejectedValue(new Error('down'))
      vi.mocked(api.ai.explain).mockResolvedValue(explained())
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await open(w)
      await ask(w)
      const box = w.get('[data-model-box]')
      expect(box.text()).not.toContain(CHECKS_FAILED)
      expect(w.get('[data-checks-line]').text()).toBe(CHECKS_FAILED)
      expect(box.element.nextElementSibling?.hasAttribute('data-checks-line')).toBe(true)
    })

    it('links a reference only when the draft holds the item, and shows its text either way', async () => {
      vi.mocked(api.ai.explain).mockResolvedValue(
        explained({
          points: [
            { kind: 'rule', ref: 'r1', text: 'Lets the web in.' },
            { kind: 'rule', ref: 'removed', text: 'No longer there.' },
          ],
        }),
      )
      const config = await draftOnRouter()
      must(config.draft).rules = [rule({ id: 'r1', zone: 'lan' })]
      const w = await mountBar()
      await settle()
      await open(w)
      await ask(w)

      const box = w.get('[data-model-box]')
      const links = w.findAllComponents(RouterLinkStub)
      expect(links).toHaveLength(1)
      expect(links[0]?.props('to')).toBe('/firewall/rules#lan')
      expect(box.text()).toContain('No longer there.')
      expect(box.get('[data-unlinked]').text()).toBe('Rule removed')
    })

    it('never makes Apply wait for it', async () => {
      const slow = later<AiExplainReply>()
      vi.mocked(api.ai.explain).mockReturnValue(slow.promise)
      vi.mocked(api.config.check).mockResolvedValue(fixture<Plan>({}))
      vi.mocked(api.config.apply).mockRejectedValue(new Error('stop here'))
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await open(w)
      await ask(w)

      const apply = button(w, 'Apply with 60s confirmation')
      expect(apply?.attributes('disabled')).toBeUndefined()
      await apply?.trigger('click')
      await flushPromises()
      expect(api.config.check).toHaveBeenCalledOnce()
      slow.resolve(explained())
    })

    it('goes on while the changes are folded, and leaves the answer for when they are opened', async () => {
      const slow = later<AiExplainReply>()
      vi.mocked(api.ai.explain).mockReturnValue(slow.promise)
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await open(w)
      await ask(w)
      const signal = vi.mocked(api.ai.explain).mock.calls[0]?.[1]

      await button(w, 'Hide 1 change')?.trigger('click')
      expect(w.get('[data-draft-details]').attributes('style')).toContain('display: none')
      expect(signal?.aborted).toBe(false)
      slow.resolve(explained())
      await flushPromises()
      await open(w)
      expect(w.get('[data-draft-details]').attributes('style') ?? '').not.toContain('display: none')
      expect(w.get('[data-model-box]').text()).toContain('Opens the web to the internet.')
    })

    it('drops the answer when the draft changes', async () => {
      vi.mocked(api.ai.explain).mockResolvedValue(explained())
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await open(w)
      await ask(w)
      expect(w.find('[data-model-box]').exists()).toBe(true)

      editHostname('another')
      await settle()
      expect(w.find('[data-model-box]').exists()).toBe(false)
      expect(useAiExplainStore().outcome('draft')).toBeNull()
    })

    it('shows what will be sent for the draft, with no call to the model', async () => {
      vi.mocked(api.ai.explainPreview).mockResolvedValue(
        fixture<AiPreviewReply>({
          text: 'Subject:\n{"changes":[]}',
          hash: 'h',
          truncated: false,
        }),
      )
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await open(w)
      await button(w, 'Show what will be sent')?.trigger('click')
      await flushPromises()
      expect(api.ai.explainPreview).toHaveBeenCalledWith(
        expect.objectContaining({ kind: 'draft' }),
        expect.any(AbortSignal),
      )
      expect(w.get('#explain-preview').text()).toContain('Subject:')
      expect(api.ai.explain).not.toHaveBeenCalled()
    })

    it('says what a draft of only secrets leaves out, and why', async () => {
      vi.mocked(api.ai.explain).mockRejectedValue(
        new ApiError(400, 'nothing to explain', [], 'nothing_to_explain'),
      )
      await draftOnRouter()
      const w = await mountBar()
      await settle()
      await open(w)
      await ask(w)
      expect(panel(w).get('[role="alert"]').text()).toBe(
        'Nothing here can be sent. The draft changes only values that never leave the router, such as a password or a key.',
      )
    })
  })
})
