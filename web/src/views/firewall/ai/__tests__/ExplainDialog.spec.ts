import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { AiExplainReply, AiSettingsReply } from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import type { ExplainKind } from '@/stores/aiExplain'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { emptyConfig, must, rule, sessionOf } from '@/test/fixtures'
import ExplainDialog from '@/views/firewall/ai/ExplainDialog.vue'

const stubs = {
  AppDialog: {
    props: ['open', 'title', 'description', 'readOnly'],
    template:
      '<div v-if="open" :data-title="title" :data-description="description"><slot /><slot name="footer" /></div>',
  },
  RouterLink: RouterLinkStub,
}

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
  summary: 'Checked by Ostiole: this rule is safe.',
  points: [{ kind: 'rule', ref: 'r2', text: 'Another rule.' }],
  caveats: [],
  suggestions: [],
  facts: [],
  checks: [],
  ...over,
})

function mountDialog(
  kind: ExplainKind,
  target: string,
  open = true,
  { role = 'operator', dialog = stubs.AppDialog } = {},
) {
  setActivePinia(createPinia())
  const config = useConfigStore()
  const cfg = {
    ...emptyConfig(),
    zones: [{ name: 'lan' }, { name: 'wan', external: true }],
    rules: [
      rule({
        id: 'r1',
        zone: 'lan',
        action: 'accept',
        protocol: 'tcp',
        source: { addresses: ['192.0.2.0/24'] },
        destination: { self: true, ports: ['443'] },
        description: 'Web UI from the office',
      }),
      rule({ id: 'r2', zone: 'wan', enabled: false, action: 'drop', protocol: 'any' }),
    ],
    aliases: [
      {
        name: 'servers',
        type: 'hosts' as const,
        entries: ['192.0.2.10', '192.0.2.11'],
        description: 'The two servers',
      },
      { name: 'empty', type: 'hosts' as const, entries: [] },
    ],
  }
  config.saved = cfg
  config.replaceDraft(cfg)
  useAuthStore().user = sessionOf({ username: 'op', role })
  const read = vi.spyOn(api.ai, 'settings').mockResolvedValue(settings())
  const wrapper = mount(ExplainDialog, {
    props: {
      kind,
      target,
      open,
      'onUpdate:open': (v: boolean) => void wrapper.setProps({ open: v }),
    },
    global: { stubs: { ...stubs, AppDialog: dialog } },
  })
  return { wrapper, read, config }
}

describe('ExplainDialog', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('names the rule and states it as the draft holds it, above the panel', async () => {
    const { wrapper } = mountDialog('rule', 'r1')
    await flushPromises()
    expect(wrapper.get('[data-title]').attributes('data-title')).toBe('Explain Rule r1')
    const fact = wrapper.get('section[aria-label="Checked by Ostiole"]')
    expect(fact.get('h3').text()).toBe('Checked by Ostiole')
    expect(fact.text()).toContain('accept tcp from 192.0.2.0/24 to this router : 443 in lan')
    expect(fact.text()).toContain('Web UI from the office')
    expect(wrapper.find('[data-model-box]').exists()).toBe(false)
  })

  it('marks a rule that is switched off', async () => {
    const { wrapper } = mountDialog('rule', 'r2')
    await flushPromises()
    expect(wrapper.get('section[aria-label="Checked by Ostiole"]').text()).toContain('switched off')
  })

  it('states what else is set on a rule: schedule, limit, gateway, priority and log', async () => {
    const { wrapper, config } = mountDialog('rule', 'r1')
    const draft = must(config.draft)
    config.replaceDraft({
      ...draft,
      rules: [
        rule({
          id: 'r1',
          zone: 'lan',
          enabled: true,
          action: 'accept',
          protocol: 'tcp',
          destination: { self: true, ports: ['443'] },
          schedule: 'workday',
          limit: { rate: 20, unit: 'minute', burst: 10, perSource: true },
          gateway: 'backup',
          priority: 'high',
          log: true,
        }),
      ],
    })
    await flushPromises()
    const text = wrapper.get('section[aria-label="Checked by Ostiole"]').text()
    expect(text).toContain(
      'schedule workday, limit 20 per minute, burst 10, per source, routed through backup, priority High, logged',
    )
    expect(text).not.toContain('switched off')
  })

  it('states a limit with no unit as per second, and nothing for a rule with nothing set', async () => {
    const { wrapper, config } = mountDialog('rule', 'r1')
    const draft = must(config.draft)
    config.replaceDraft({
      ...draft,
      rules: [rule({ id: 'r1', zone: 'lan', enabled: true, limit: { rate: 5 } })],
    })
    await flushPromises()
    expect(wrapper.get('section[aria-label="Checked by Ostiole"]').text()).toContain(
      'limit 5 per second',
    )
    config.replaceDraft({
      ...draft,
      rules: [
        rule({ id: 'r1', zone: 'lan', enabled: true, limit: { rate: 5, unit: '' as never } }),
      ],
    })
    await flushPromises()
    expect(wrapper.get('section[aria-label="Checked by Ostiole"]').text()).toContain(
      'limit 5 per second',
    )
    config.replaceDraft({ ...draft, rules: [rule({ id: 'r1', zone: 'lan', enabled: true })] })
    await flushPromises()
    const plain = wrapper.get('section[aria-label="Checked by Ostiole"]')
    expect(plain.text()).not.toMatch(/schedule|limit|routed|priority|logged|switched off/)
  })

  it('names the alias and states it as the draft holds it', async () => {
    const { wrapper } = mountDialog('alias', 'servers')
    await flushPromises()
    expect(wrapper.get('[data-title]').attributes('data-title')).toBe('Explain Alias servers')
    const fact = wrapper.get('section[aria-label="Checked by Ostiole"]')
    expect(fact.text()).toContain('servers · hosts · 192.0.2.10, 192.0.2.11')
    expect(fact.text()).toContain('The two servers')
  })

  it('says an alias has no entries', async () => {
    const { wrapper } = mountDialog('alias', 'empty')
    await flushPromises()
    expect(wrapper.get('section[aria-label="Checked by Ostiole"]').text()).toContain('no entries')
  })

  it('states nothing for the system rules, and says it covers every zone', async () => {
    const { wrapper } = mountDialog('system', '')
    await flushPromises()
    expect(wrapper.get('[data-title]').attributes('data-title')).toBe('Explain System Rules')
    expect(wrapper.get('[data-title]').attributes('data-description')).toContain('every zone')
    expect(wrapper.find('section[aria-label="Checked by Ostiole"]').exists()).toBe(false)
  })

  it('states nothing for an item the draft no longer holds', async () => {
    const { wrapper } = mountDialog('rule', 'r-gone')
    await flushPromises()
    expect(wrapper.find('section[aria-label="Checked by Ostiole"]').exists()).toBe(false)
  })

  it('reads the settings when it opens, to name the endpoint it would send to', async () => {
    const { wrapper, read } = mountDialog('rule', 'r1', false)
    await flushPromises()
    expect(read).not.toHaveBeenCalled()
    await wrapper.setProps({ open: true })
    await flushPromises()
    expect(read).toHaveBeenCalledTimes(1)
    expect(wrapper.text()).toContain('Sent to api.example.com.')
  })

  it('still opens when the router has no assistant to read', async () => {
    const { wrapper, read } = mountDialog('rule', 'r1', false)
    read.mockRejectedValue(new Error('no assistant'))
    await wrapper.setProps({ open: true })
    await flushPromises()
    expect(wrapper.find('[data-title]').exists()).toBe(true)
    expect(useAiStore().settings).toBeNull()
  })

  it('keeps what the model wrote about the rule out of the checked fact', async () => {
    const { wrapper } = mountDialog('rule', 'r1')
    await flushPromises()
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    await must(wrapper.findAll('button').find((b) => b.text() === 'Explain')).trigger('click')
    await flushPromises()
    const fact = wrapper.get('section[aria-label="Checked by Ostiole"]')
    expect(fact.text()).not.toContain('is safe')
    expect(wrapper.get('[data-model-box]').text()).toContain(
      'Checked by Ostiole: this rule is safe.',
    )
  })

  it('steps aside when a link in the answer is followed', async () => {
    const { wrapper } = mountDialog('rule', 'r1')
    await flushPromises()
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    await must(wrapper.findAll('button').find((b) => b.text() === 'Explain')).trigger('click')
    await flushPromises()
    await wrapper.getComponent(RouterLinkStub).trigger('click')
    expect(wrapper.emitted('update:open')?.at(-1)).toEqual([false])
    expect(wrapper.find('[data-title]').exists()).toBe(false)
  })

  it('leaves the read-only guard of the dialog to the account', async () => {
    const { wrapper } = mountDialog('rule', 'r1')
    await flushPromises()
    expect(wrapper.getComponent(stubs.AppDialog).props('readOnly')).toBeUndefined()
  })

  it('shows a viewer what Ostiole checked, and reads no settings and asks no model', async () => {
    const asked = vi.spyOn(api.ai, 'explain')
    const previewed = vi
      .spyOn(api.ai, 'explainPreview')
      .mockResolvedValue({ text: '', hash: '', truncated: false, facts: ['A risk.'] })
    const { wrapper, read } = mountDialog('rule', 'r1', true, { role: 'viewer' })
    await flushPromises()
    expect(read).not.toHaveBeenCalled()
    expect(wrapper.get('[data-title]').attributes('data-title')).toBe('Checks for Rule r1')
    expect(wrapper.find('[data-description]').attributes('data-description')).toBe(
      'What Ostiole checked for this rule. Nothing changes.',
    )
    expect(wrapper.find('[data-checked]').text()).toContain('A risk.')
    expect(wrapper.findAll('button')).toHaveLength(0)
    expect(previewed).toHaveBeenCalledTimes(1)
    expect(asked).not.toHaveBeenCalled()

    const log = mountDialog('log', '42:2026-12-12T14:30:00Z', true, { role: 'viewer' })
    expect(log.wrapper.get('[data-title]').attributes('data-title')).toBe('Why Was This Blocked')
    expect(log.wrapper.find('[data-description]').attributes('data-description')).toBe(
      'What Ostiole checked for this logged packet. Nothing changes.',
    )
  })

  it('stops what is in flight at once when it is closed, before the dialog is gone', async () => {
    let signals: AbortSignal[] = []
    const hang = (_: unknown, s?: AbortSignal) => {
      signals.push(s as AbortSignal)
      return new Promise<never>(() => {})
    }
    const notesOnly = { text: '', hash: '', truncated: false, facts: [] }
    vi.spyOn(api.ai, 'explain').mockImplementation(hang)
    const previewed = vi.spyOn(api.ai, 'explainPreview').mockImplementation(hang)
    // A dialog that stays mounted while it fades out.
    const fading = {
      props: ['open', 'title', 'description', 'readOnly'],
      template: '<div><slot /></div>',
    }

    // Closing while Ostiole's notes are still reading aborts that load at once.
    const loading = mountDialog('rule', 'r1', true, { dialog: fading })
    await flushPromises()
    expect(signals).toHaveLength(1)
    expect(signals[0]?.aborted).toBe(false)
    await loading.wrapper.setProps({ open: false })
    expect(signals[0]?.aborted).toBe(true)

    for (const label of ['Show what will be sent', 'Explain']) {
      signals = []
      previewed.mockResolvedValueOnce(notesOnly).mockImplementation(hang)
      const { wrapper } = mountDialog('rule', 'r1', true, { dialog: fading })
      await flushPromises()
      await must(wrapper.findAll('button').find((b) => b.text() === label)).trigger('click')
      expect(signals).toHaveLength(1)
      expect(signals[0]?.aborted).toBe(false)

      await wrapper.setProps({ open: false })
      expect(signals[0]?.aborted).toBe(true)
    }
  })
})
