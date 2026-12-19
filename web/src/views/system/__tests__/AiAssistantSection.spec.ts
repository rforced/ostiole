import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError, api } from '@/lib/api'
import type { AiModelsReply, AiSettingsReply } from '@/lib/types.gen'
import { SELF_SIGNED, useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'
import { useConfirmStore } from '@/stores/confirm'
import { must, sessionOf } from '@/test/fixtures'
import AiAssistantSection from '@/views/system/AiAssistantSection.vue'

vi.mock('@/lib/api', async (original) => ({
  ...(await original<typeof import('@/lib/api')>()),
  api: {
    ai: {
      settings: vi.fn(),
      saveSettings: vi.fn(),
      test: vi.fn(),
      models: vi.fn(),
      refreshModels: vi.fn(),
    },
  },
}))

const ENDPOINT = 'https://api.example.com/v1'
const OTHER_ENDPOINT = 'https://llm.example.net/v1'
const MODEL = 'acme/model-a'
const OTHER = 'acme/model-b'
const STAMP = '2026-12-10T09:00:00Z'

const nothing: AiSettingsReply = {
  enabled: false,
  ready: false,
  model: '',
  host: '',
  endpoint: '',
  keySet: false,
  plainHttp: false,
  updated: '',
}

const saved = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  ...nothing,
  host: 'api.example.com',
  endpoint: ENDPOINT,
  model: MODEL,
  effort: 'low',
  updated: STAMP,
  ...over,
})

const none: AiModelsReply = { models: [], state: 'none', skipped: 0, truncated: false }
const loaded: AiModelsReply = {
  models: [{ id: MODEL }, { id: OTHER }],
  state: 'listed',
  fetchedAt: '2026-12-09T10:00:00Z',
  skipped: 0,
  truncated: false,
}

async function open(s: AiSettingsReply = nothing, models: AiModelsReply = none) {
  useAuthStore().user = sessionOf({ username: 'root', role: 'admin' })
  vi.mocked(api.ai.settings).mockResolvedValue(s)
  vi.mocked(api.ai.models).mockResolvedValue(models)
  const wrapper = mount(AiAssistantSection)
  await flushPromises()
  return wrapper
}

type Wrapper = Awaited<ReturnType<typeof open>>
const button = (wrapper: Wrapper, label: string) =>
  must(wrapper.findAll('button').find((b) => b.text() === label))
const hasButton = (wrapper: Wrapper, label: string) =>
  wrapper.findAll('button').some((b) => b.text() === label)
const field = (wrapper: Wrapper, id: string) => wrapper.get<HTMLInputElement>(`#${id}`)
const switchOf = (wrapper: Wrapper) => wrapper.get<HTMLInputElement>('#ai-enabled')
const beside = (wrapper: Wrapper, label: string) =>
  must(button(wrapper, label).element.parentElement).textContent
const switchHint = (wrapper: Wrapper) =>
  wrapper.get('label[for=ai-enabled]').text().replace('Enabled', '').trim()

describe('AiAssistantSection', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.resetAllMocks()
  })

  // Opening the card is a read of this router's files and cache.
  it('reads the settings and the cached models and calls nothing else', async () => {
    await open()
    expect(api.ai.settings).toHaveBeenCalledTimes(1)
    expect(api.ai.models).toHaveBeenCalledTimes(1)
    expect(api.ai.refreshModels).not.toHaveBeenCalled()
    expect(api.ai.test).not.toHaveBeenCalled()
    expect(api.ai.saveSettings).not.toHaveBeenCalled()
  })

  it('says what a question sends, to whom, and where the settings are kept', async () => {
    const wrapper = await open()
    const text = wrapper.text()
    const card = text.slice(0, text.indexOf('Endpoint'))
    expect(card).toContain(
      "each question goes to the endpoint below as you typed it, with this router's configuration: zones, interfaces, aliases, schedules, gateways, VPN peers with their names and addresses, the firewall and NAT rules, the management ports, and every description written on them.",
    )
    expect(card).toContain(
      'The devices this router knows go too, with their names, addresses and MAC addresses. Nothing is replaced or hidden, with two exceptions.',
    )
    expect(card).toContain(
      'Passwords, keys and tokens in their own fields are never sent; anything typed into a description or the question goes as written. Of a list fetched from a URL only the host name is sent.',
    )
    expect(card).toContain(
      "Explain on a rule, an alias or the system rules sends the same configuration and device list, with that rule, that alias or the system rules. The system rules include the reverse proxy's access entries, with their descriptions and sources, and each zone's anti-lockout source list.",
    )
    expect(card).toContain(
      "Explain on the draft, in the Apply bar, sends the same configuration and device list, with what the draft changes against the saved configuration, old values and removed rows included, in the names, addresses, ports and descriptions of zones, interfaces, aliases, schedules, gateways, VPN peers, rules, NAT and management ports. For every other part, DHCP, DNS, notifications, the reverse proxy, cron jobs and sign-in settings among them, only a count of how many settings changed in each goes. Ostiole's list of the draft's risks goes with it.",
    )
    expect(card).toContain('“Show what will be sent” shows the exact text first.')
    expect(card).toContain('Whoever runs the endpoint can store and read what is sent.')
    expect(card).toContain(
      "The endpoint sees this router's public address, and a key is billed by its provider.",
    )
    for (const gone of [
      'stand-in',
      'common English',
      'other languages',
      'withheld',
      'replaced with',
    ]) {
      expect(card).not.toContain(gone)
    }
    expect(text).toContain('save at once, outside Apply and History')
    expect(text).toContain('holds the key')
  })

  it('is titled in title case', async () => {
    const wrapper = await open()
    expect(wrapper.get('h2').text()).toBe('AI Assistant')
  })

  describe('the endpoint', () => {
    it('is a plain field with no example in it, and the format in its help', async () => {
      const wrapper = await open()
      const endpoint = field(wrapper, 'ai-endpoint')
      expect(endpoint.attributes('placeholder')).toBeUndefined()
      expect(endpoint.element.value).toBe('')
      expect(wrapper.text()).toContain('Up to and including /v1, as in https://api.example.com/v1.')
    })

    it('always says a self-signed certificate is refused, and what to do about it', async () => {
      for (const s of [nothing, saved()]) {
        const wrapper = await open(s)
        expect(wrapper.text()).toContain(
          'A server with a self-signed certificate is refused. Use http with its private address, or give it a certificate from a public authority.',
        )
      }
    })

    it('points at Remove endpoint when the field is emptied, and not before an endpoint is saved', async () => {
      const hint = 'Use Remove endpoint to clear it.'
      const wrapper = await open(saved())
      expect(wrapper.text()).not.toContain(hint)
      await field(wrapper, 'ai-endpoint').setValue('')
      expect(wrapper.text()).toContain(hint)
      expect(button(wrapper, 'Save').element.disabled).toBe(true)
      // Save is off for an empty field, so no other hint sends anyone to it.
      expect(switchHint(wrapper)).toBe('Type the saved endpoint back first.')
      expect(beside(wrapper, 'Load models')).toContain('Type the saved endpoint back first.')
      expect(beside(wrapper, 'Test')).toContain('Type the saved endpoint back first.')
      expect(wrapper.text()).not.toContain('Save the changes first.')
      expect(wrapper.text()).not.toContain('Save the endpoint first.')
      await field(wrapper, 'ai-endpoint').setValue(ENDPOINT)
      expect(wrapper.text()).not.toContain('Type the saved endpoint back first.')
      expect((await open()).text()).not.toContain(hint)
    })

    it('shows what is saved', async () => {
      const wrapper = await open(saved())
      expect(field(wrapper, 'ai-endpoint').element.value).toBe(ENDPOINT)
    })

    it('warns about plain http while the typed or the saved address is http, and not for https', async () => {
      let wrapper = await open(saved())
      expect(wrapper.text()).not.toContain('plain http')
      await field(wrapper, 'ai-endpoint').setValue('http://192.0.2.10:8080/v1')
      expect(wrapper.text()).toContain('This endpoint uses plain http.')
      expect(wrapper.text()).toContain('to whatever answers at this address or on this name')
      expect(wrapper.text()).toContain(
        "Prefer the server's address or a host override to a name a device can claim.",
      )
      await field(wrapper, 'ai-endpoint').setValue(ENDPOINT)
      expect(wrapper.text()).not.toContain('plain http')

      wrapper = await open(
        saved({
          endpoint: 'http://192.0.2.10:8080/v1',
          host: '192.0.2.10:8080',
          plainHttp: true,
        }),
      )
      expect(wrapper.text()).toContain('This endpoint uses plain http.')
    })
  })

  describe('before anything is saved', () => {
    it('cannot be switched on, tested or asked for models, and says what to do first', async () => {
      const wrapper = await open()
      expect(switchOf(wrapper).element.disabled).toBe(true)
      expect(button(wrapper, 'Test').element.disabled).toBe(true)
      expect(wrapper.text()).toContain('Save an endpoint and a model first.')
      expect(button(wrapper, 'Load models').element.disabled).toBe(true)
      expect(wrapper.text()).toContain('Save the endpoint first.')
      expect(button(wrapper, 'Save').element.disabled).toBe(true)
    })

    it('offers a text field for the model, and says the models are not loaded', async () => {
      const wrapper = await open()
      expect(field(wrapper, 'ai-model').element.tagName).toBe('INPUT')
      expect(wrapper.text()).toContain('Models are not loaded.')
      expect(hasButton(wrapper, 'Type a name instead')).toBe(false)
    })

    it('saves the endpoint, the model and a key while off, with the empty stamp and no test', async () => {
      const wrapper = await open()
      await field(wrapper, 'ai-endpoint').setValue(` ${ENDPOINT} `)
      await field(wrapper, 'ai-key').setValue('typed-key')
      await field(wrapper, 'ai-model').setValue(MODEL)
      vi.mocked(api.ai.saveSettings).mockResolvedValue(saved({ keySet: true }))
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: false,
        endpoint: ENDPOINT,
        model: MODEL,
        effort: 'low',
        basedOn: '',
        key: 'typed-key',
      })
      expect(field(wrapper, 'ai-key').element.value).toBe('A key is saved')
      expect(field(wrapper, 'ai-endpoint').element.value).toBe(ENDPOINT)
      expect(button(wrapper, 'Save').element.disabled).toBe(true)
      expect(api.ai.test).not.toHaveBeenCalled()
    })

    it('sends no key when none was typed, a server on the LAN may need none', async () => {
      const wrapper = await open()
      await field(wrapper, 'ai-endpoint').setValue(ENDPOINT)
      expect(wrapper.text()).toContain(
        'Leave empty for a server that needs none. It is never shown again.',
      )
      vi.mocked(api.ai.saveSettings).mockResolvedValue(saved())
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(vi.mocked(api.ai.saveSettings).mock.calls[0]?.[0]).not.toHaveProperty('key')
    })
  })

  describe('the key', () => {
    it('is never shown, and says once that older backups keep a removed key', async () => {
      const wrapper = await open(saved({ keySet: true, enabled: true, ready: true }))
      const key = field(wrapper, 'ai-key')
      expect(key.element.value).toBe('A key is saved')
      expect(key.element.readOnly).toBe(true)
      expect(button(wrapper, 'Replace')).toBeTruthy()
      expect(button(wrapper, 'Remove key')).toBeTruthy()
      expect(wrapper.text()).toContain(
        'Removing it does not revoke the key at its provider. Older backups, remote and local, still hold it.',
      )
      expect(wrapper.text().match(/older backups/gi)).toHaveLength(1)
    })

    it('is replaced by typing a new one, and the old one can be kept', async () => {
      const wrapper = await open(saved({ keySet: true }))
      await button(wrapper, 'Replace').trigger('click')
      const key = field(wrapper, 'ai-key')
      expect(key.element.readOnly).toBe(false)
      expect(key.element.value).toBe('')
      expect(key.attributes('type')).toBe('password')
      await key.setValue('new-key')
      await button(wrapper, 'Keep the saved key').trigger('click')
      expect(field(wrapper, 'ai-key').element.value).toBe('A key is saved')
      await button(wrapper, 'Replace').trigger('click')
      expect(field(wrapper, 'ai-key').element.value).toBe('')
    })

    it('is removed offline, once confirmed, with the saved endpoint and the stamp', async () => {
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
      const wrapper = await open(saved({ keySet: true, enabled: true, ready: true }))
      vi.mocked(api.ai.saveSettings).mockResolvedValue(saved())
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      await button(wrapper, 'Remove key').trigger('click')
      await flushPromises()
      expect(ask).toHaveBeenCalledWith(
        expect.objectContaining({
          question: 'Remove the key?',
          description: expect.stringContaining('revoke it at its provider') as string,
        }),
      )
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: false,
        endpoint: ENDPOINT,
        model: MODEL,
        basedOn: STAMP,
        clearKey: true,
      })
      expect(api.ai.test).not.toHaveBeenCalled()
      expect(api.ai.refreshModels).not.toHaveBeenCalled()
      expect(field(wrapper, 'ai-key').element.value).toBe('')
      expect(switchOf(wrapper).element.checked).toBe(false)
    })

    it('forgets a typed key when the saved one is removed', async () => {
      vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
      const wrapper = await open(saved({ keySet: true, enabled: true, ready: true }))
      await button(wrapper, 'Replace').trigger('click')
      await field(wrapper, 'ai-key').setValue('typed-key')
      vi.mocked(api.ai.saveSettings).mockResolvedValue(saved())
      await button(wrapper, 'Remove key').trigger('click')
      await flushPromises()
      expect(field(wrapper, 'ai-key').element.value).toBe('')
      expect(wrapper.text()).not.toContain('typed-key')
    })

    it('stays when the confirm is declined', async () => {
      vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
      const wrapper = await open(saved({ keySet: true }))
      await button(wrapper, 'Remove key').trigger('click')
      await flushPromises()
      expect(api.ai.saveSettings).not.toHaveBeenCalled()
    })

    it('is warned about before a new endpoint is saved, until a key is typed', async () => {
      const wrapper = await open(saved({ keySet: true }))
      const warning =
        'Saving a new endpoint removes the saved key. Type its key here if it needs one.'
      expect(wrapper.text()).not.toContain(warning)
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(wrapper.text()).toContain(warning)
      // The field the warning asks for takes the key at once, with no Replace in between.
      const key = field(wrapper, 'ai-key')
      expect(key.element.readOnly).toBe(false)
      expect(key.attributes('type')).toBe('password')
      expect(key.element.value).toBe('')
      expect(hasButton(wrapper, 'Replace')).toBe(false)
      expect(hasButton(wrapper, 'Keep the saved key')).toBe(false)
      await key.setValue('typed-key')
      expect(wrapper.text()).not.toContain(warning)
    })

    it('stays a typed replacement when the endpoint goes back to the saved one', async () => {
      const wrapper = await open(saved({ keySet: true }))
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      await field(wrapper, 'ai-key').setValue('typed-key')
      await field(wrapper, 'ai-endpoint').setValue(ENDPOINT)
      expect(field(wrapper, 'ai-key').element.value).toBe('typed-key')
      await button(wrapper, 'Keep the saved key').trigger('click')
      expect(field(wrapper, 'ai-key').element.value).toBe('A key is saved')
    })

    it('is not warned about for a respelling of the saved endpoint', async () => {
      const wrapper = await open(saved({ keySet: true }))
      for (const respelt of [
        `${ENDPOINT}/`,
        'HTTPS://API.EXAMPLE.COM/v1',
        'https://api.example.com:443/v1',
        `${ENDPOINT}/chat/completions`,
        `  ${ENDPOINT}  `,
      ]) {
        await field(wrapper, 'ai-endpoint').setValue(respelt)
        expect(wrapper.text(), respelt).not.toContain('removes the saved key')
        expect(button(wrapper, 'Save').element.disabled, respelt).toBe(true)
      }
      await field(wrapper, 'ai-endpoint').setValue('https://api.example.com/v2')
      expect(wrapper.text()).toContain('removes the saved key')
    })

    it('is a change when the path holds an empty segment, which the router refuses', async () => {
      const wrapper = await open(saved({ keySet: true }))
      await field(wrapper, 'ai-endpoint').setValue(`${ENDPOINT}//chat/completions`)
      expect(wrapper.text()).toContain('removes the saved key')
      expect(button(wrapper, 'Save').element.disabled).toBe(false)
    })

    it('has no warning when there is no key to lose', async () => {
      const wrapper = await open(saved())
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(wrapper.text()).not.toContain('removes the saved key')
    })

    it('is said to be gone after a save that dropped it, until the next change', async () => {
      const wrapper = await open(saved({ keySet: true }))
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      vi.mocked(api.ai.saveSettings).mockResolvedValue(
        saved({
          endpoint: OTHER_ENDPOINT,
          host: 'llm.example.net',
          keyCleared: true,
          updated: 'T2',
        }),
      )
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: false,
        endpoint: OTHER_ENDPOINT,
        model: MODEL,
        effort: 'low',
        basedOn: STAMP,
      })
      expect(wrapper.get('[role=status]').text()).toBe(
        'The saved key was removed because the endpoint changed.',
      )
      expect(field(wrapper, 'ai-key').element.value).toBe('')

      vi.mocked(api.ai.saveSettings).mockResolvedValue(saved({ endpoint: OTHER_ENDPOINT }))
      await field(wrapper, 'ai-model').setValue(OTHER)
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(wrapper.find('[role=status]').exists()).toBe(false)
    })
  })

  describe('the switch', () => {
    it('is off until an endpoint and a model are saved, however much is typed', async () => {
      const wrapper = await open()
      await field(wrapper, 'ai-endpoint').setValue(ENDPOINT)
      await field(wrapper, 'ai-model').setValue(MODEL)
      expect(switchOf(wrapper).element.disabled).toBe(true)

      const noModel = await open(saved({ model: '' }))
      expect(switchOf(noModel).element.disabled).toBe(true)
    })

    it('says it sends a test request while off, and turns on by the saved settings', async () => {
      const wrapper = await open(saved({ keySet: true }), loaded)
      expect(switchOf(wrapper).element.disabled).toBe(false)
      expect(switchHint(wrapper)).toBe('Sends a short test request to the endpoint.')
      vi.mocked(api.ai.saveSettings).mockResolvedValue(
        saved({ enabled: true, ready: true, keySet: true, mode: 'schema', updated: 'T2' }),
      )
      await switchOf(wrapper).setValue(true)
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledTimes(1)
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: true,
        endpoint: ENDPOINT,
        model: MODEL,
        basedOn: STAMP,
      })
      expect(switchOf(wrapper).element.checked).toBe(true)
      // Switching off sends nothing, so the hint goes while it is on.
      expect(switchHint(wrapper)).toBe('')
    })

    it('turns on with the model that is picked, in the one save that tests it', async () => {
      const wrapper = await open(saved({ keySet: true }), loaded)
      await field(wrapper, 'ai-model').setValue(OTHER)
      expect(switchOf(wrapper).element.disabled).toBe(false)
      vi.mocked(api.ai.saveSettings).mockResolvedValue(
        saved({ enabled: true, ready: true, keySet: true, model: OTHER, updated: 'T2' }),
      )
      await switchOf(wrapper).setValue(true)
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledTimes(1)
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: true,
        endpoint: ENDPOINT,
        model: OTHER,
        basedOn: STAMP,
      })
      expect(field(wrapper, 'ai-model').element.value).toBe(OTHER)
      expect(button(wrapper, 'Save').element.disabled).toBe(true)
    })

    it('turns on a saved endpoint with the model picked from its list, none being saved yet', async () => {
      const wrapper = await open(saved({ model: '' }), loaded)
      expect(switchOf(wrapper).element.disabled).toBe(true)
      expect(switchHint(wrapper)).toBe('Pick a model first.')
      await field(wrapper, 'ai-model').setValue(MODEL)
      expect(switchOf(wrapper).element.disabled).toBe(false)
      vi.mocked(api.ai.saveSettings).mockResolvedValue(saved({ enabled: true, ready: true }))
      await switchOf(wrapper).setValue(true)
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: true,
        endpoint: ENDPOINT,
        model: MODEL,
        basedOn: STAMP,
      })
    })

    it('cannot turn on while the endpoint or the key holds an edit that is not saved', async () => {
      const wrapper = await open(saved({ keySet: true }), loaded)
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(switchOf(wrapper).element.disabled).toBe(true)
      expect(switchHint(wrapper)).toBe('Save the changes first.')
      await field(wrapper, 'ai-endpoint').setValue(ENDPOINT)
      expect(switchOf(wrapper).element.disabled).toBe(false)

      await field(wrapper, 'ai-key').setValue('typed-key')
      expect(switchOf(wrapper).element.disabled).toBe(true)
      expect(switchHint(wrapper)).toBe('Save the changes first.')
      expect(api.ai.saveSettings).not.toHaveBeenCalled()
    })

    it('always turns off, whatever the fields hold, and sends the saved model', async () => {
      const wrapper = await open(saved({ keySet: true, enabled: true, ready: true }), loaded)
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      await field(wrapper, 'ai-key').setValue('typed-key')
      await field(wrapper, 'ai-model').setValue(OTHER)
      expect(switchOf(wrapper).element.disabled).toBe(false)
      vi.mocked(api.ai.saveSettings).mockResolvedValue(saved({ keySet: true, updated: 'T2' }))
      await switchOf(wrapper).setValue(false)
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: false,
        endpoint: ENDPOINT,
        model: MODEL,
        basedOn: STAMP,
      })
      expect(field(wrapper, 'ai-endpoint').element.value).toBe(OTHER_ENDPOINT)
      expect(field(wrapper, 'ai-key').element.value).toBe('typed-key')
      expect(field(wrapper, 'ai-model').element.value).toBe(OTHER)
    })

    it('says it saves the model picked here when that differs from the saved one', async () => {
      const wrapper = await open(saved(), loaded)
      expect(switchHint(wrapper)).toBe('Sends a short test request to the endpoint.')
      await field(wrapper, 'ai-model').setValue(OTHER)
      expect(switchHint(wrapper)).toBe(
        'Saves the model picked here and sends a short test request to the endpoint.',
      )
      await field(wrapper, 'ai-model').setValue(MODEL)
      expect(switchHint(wrapper)).toBe('Sends a short test request to the endpoint.')
    })

    it('drops an earlier test result once it has turned on', async () => {
      const wrapper = await open(saved({ keySet: true }), loaded)
      vi.mocked(api.ai.test).mockResolvedValue({ ok: false, reason: 'upstream' })
      await button(wrapper, 'Test').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=status]').text()).toBe('The endpoint did not answer properly.')

      vi.mocked(api.ai.saveSettings).mockResolvedValue(
        saved({ enabled: true, ready: true, keySet: true, mode: 'prompt', updated: 'T2' }),
      )
      await switchOf(wrapper).setValue(true)
      await flushPromises()
      expect(wrapper.find('[role=status]').exists()).toBe(false)
      expect(wrapper.text()).toContain('This endpoint accepts no reply format.')
    })

    it('has the switch describe itself to a screen reader by its hint', async () => {
      const wrapper = await open(saved())
      const hint = must(switchOf(wrapper).attributes('aria-describedby'))
      expect(wrapper.get(`[id="${hint}"]`).text()).toBe(
        'Sends a short test request to the endpoint.',
      )
      const on = await open(saved({ enabled: true, ready: true }))
      expect(switchOf(on).attributes('aria-describedby')).toBeUndefined()
    })

    it('turns off without a test and without the key', async () => {
      const wrapper = await open(saved({ keySet: true, enabled: true, ready: true }))
      expect(switchOf(wrapper).element.checked).toBe(true)
      vi.mocked(api.ai.saveSettings).mockResolvedValue(saved({ keySet: true }))
      await switchOf(wrapper).setValue(false)
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: false,
        endpoint: ENDPOINT,
        model: MODEL,
        basedOn: STAMP,
      })
      expect(api.ai.test).not.toHaveBeenCalled()
    })

    it('shows why it was refused and puts the switch back', async () => {
      const wrapper = await open(saved({ keySet: true }))
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(422, 'the endpoint refused the key', [], 'key_refused'),
      )
      await switchOf(wrapper).setValue(true)
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe('The endpoint refused the key.')
      expect(switchOf(wrapper).element.checked).toBe(false)
    })

    it('says the certificate sentence when the certificate was refused', async () => {
      const wrapper = await open(saved())
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(502, "the endpoint's certificate was refused; x", [], 'certificate'),
      )
      await switchOf(wrapper).setValue(true)
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(`${SELF_SIGNED} Nothing was saved.`)
    })
  })

  describe('the status report switch', () => {
    const reportSwitch = (wrapper: Wrapper) => wrapper.get<HTMLInputElement>('#ai-report')
    const reportHint = (wrapper: Wrapper) =>
      wrapper.get('label[for=ai-report]').text().replace('Summarise status reports', '').trim()

    it('is its own switch, off by default, with the assistant not required to set it', async () => {
      const wrapper = await open(saved({ keySet: true, report: false, reportReady: false }))
      expect(reportSwitch(wrapper).element.checked).toBe(false)
      expect(reportSwitch(wrapper).element.disabled).toBe(false)
      expect(wrapper.get('legend').text()).toBeTruthy()
      expect(wrapper.text()).toContain('Status reports')
      expect(switchOf(wrapper).element.checked).toBe(false)
    })

    it('is off, and says to save an endpoint first, until one is saved', async () => {
      const wrapper = await open()
      expect(reportSwitch(wrapper).element.disabled).toBe(true)
      expect(reportHint(wrapper)).toBe('Save an endpoint first.')
    })

    it('says it takes effect only while the assistant is on', async () => {
      const off = await open(saved({ report: true, reportReady: false }))
      expect(reportSwitch(off).element.checked).toBe(true)
      expect(reportHint(off)).toBe('Takes effect while the AI assistant is on.')
      const on = await open(saved({ enabled: true, ready: true, report: true, reportReady: true }))
      expect(reportHint(on)).toBe('')
    })

    it('says what is sent, what never is, and that the endpoint keeps what it likes', async () => {
      const text = (await open(saved())).text()
      expect(text).toContain(
        'each daily status report, and each report you ask to have summarised on the Dashboard, also goes to the endpoint, as the Dashboard shows it: counts, times and events with the names of uplinks, interfaces, zones, sites, address lists and blocklists, backup jobs, drives and certificates, the addresses of WAF clients, and each device first seen by its name, or its address when it has none, or its MAC address or DHCP DUID when it has neither. Nothing is replaced or hidden. An email or webhook notice carries the summary as written, so it may name devices and WAF clients.',
      )
      expect(text).toContain(
        "Never sent: this router's name, drive models, account names, passwords and keys, error messages, log text and version numbers.",
      )
      expect(text).toContain('the report goes out without a summary')
      const card = text.slice(text.indexOf('Status reports'))
      expect(card).not.toContain('stand-in')
      expect(card).not.toContain('GW_1')
    })

    it('says the endpoint can store and read what is sent once in the report text', async () => {
      const text = (await open(saved())).text()
      const card = text.slice(text.indexOf('Status reports'))
      const sentence =
        'Ostiole cannot know what the endpoint keeps: whoever runs it can store and read what is sent.'
      expect(card.split(sentence)).toHaveLength(2)
    })

    it('turns on by the saved settings alone, keeping the assistant as it is', async () => {
      const wrapper = await open(saved({ keySet: true }))
      vi.mocked(api.ai.saveSettings).mockResolvedValue(saved({ keySet: true, report: true }))
      await reportSwitch(wrapper).setValue(true)
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: false,
        endpoint: ENDPOINT,
        model: MODEL,
        basedOn: STAMP,
        report: true,
      })
      expect(api.ai.test).not.toHaveBeenCalled()
      expect(reportSwitch(wrapper).element.checked).toBe(true)
    })

    it('turns off without touching the assistant or the key', async () => {
      const wrapper = await open(
        saved({ keySet: true, enabled: true, ready: true, report: true, reportReady: true }),
      )
      vi.mocked(api.ai.saveSettings).mockResolvedValue(
        saved({ keySet: true, enabled: true, ready: true }),
      )
      await reportSwitch(wrapper).setValue(false)
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: true,
        endpoint: ENDPOINT,
        model: MODEL,
        basedOn: STAMP,
        report: false,
      })
      expect(switchOf(wrapper).element.checked).toBe(true)
    })

    it('sends the report switch with the assistant switch, which leaves it as it is', async () => {
      const wrapper = await open(saved({ keySet: true, enabled: true, ready: true, report: true }))
      vi.mocked(api.ai.saveSettings).mockResolvedValue(saved({ keySet: true, report: true }))
      await switchOf(wrapper).setValue(false)
      await flushPromises()
      expect(vi.mocked(api.ai.saveSettings).mock.calls[0]?.[0]).not.toHaveProperty('report')
      expect(reportSwitch(wrapper).element.checked).toBe(true)
    })

    it('cannot turn on while the endpoint holds an edit that is not saved, but can turn off', async () => {
      const wrapper = await open(saved())
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(reportSwitch(wrapper).element.disabled).toBe(true)
      expect(reportHint(wrapper)).toBe('Save the changes first.')
      const on = await open(saved({ report: true }))
      await field(on, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(reportSwitch(on).element.disabled).toBe(false)
    })

    it('shows why it was refused and puts the switch back', async () => {
      const wrapper = await open(saved())
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(409, 'changed', [], 'settings_changed'),
      )
      await reportSwitch(wrapper).setValue(true)
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'These settings changed elsewhere. Check them and try again.',
      )
      expect(reportSwitch(wrapper).element.checked).toBe(false)
    })

    it('is said to turn off with the key, and with a new endpoint', async () => {
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
      const wrapper = await open(saved({ keySet: true, report: true }))
      await button(wrapper, 'Remove key').trigger('click')
      expect(ask).toHaveBeenCalledWith(
        expect.objectContaining({
          description:
            'The AI assistant and status report summaries turn off. Older backups still hold the key, so revoke it at its provider too.',
        }),
      )
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(wrapper.text()).toContain('Saving a new endpoint turns status report summaries off.')
    })

    it('is said to turn off with the assistant when both are on', async () => {
      const wrapper = await open(saved({ enabled: true, ready: true, report: true }))
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(wrapper.text()).toContain(
        'Saving a new endpoint turns the assistant and status report summaries off. Then load its models, pick one and turn the assistant on.',
      )
    })

    it('is named when the endpoint is removed', async () => {
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
      const wrapper = await open(saved({ keySet: true, report: true }))
      await button(wrapper, 'Remove endpoint').trigger('click')
      expect(ask).toHaveBeenCalledWith(
        expect.objectContaining({
          description: expect.stringContaining(
            'The AI assistant and status report summaries turn off, and the model and key go with it.',
          ) as string,
        }),
      )
    })

    it('leaves the old words alone while the switch is off', async () => {
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
      const wrapper = await open(saved({ keySet: true }))
      await button(wrapper, 'Remove key').trigger('click')
      expect(ask).toHaveBeenCalledWith(
        expect.objectContaining({
          description:
            'The AI assistant turns off. Older backups still hold the key, so revoke it at its provider too.',
        }),
      )
    })
  })

  describe('the firewall log lines switch', () => {
    const logsSwitch = (wrapper: Wrapper) => wrapper.get<HTMLInputElement>('#ai-send-logs')
    const logsHint = (wrapper: Wrapper) =>
      wrapper.get('label[for=ai-send-logs]').text().replace('Send firewall log lines', '').trim()

    it('is its own switch, off by default, with the assistant not required to set it', async () => {
      const wrapper = await open(saved({ keySet: true, sendLogs: false, logsReady: false }))
      expect(logsSwitch(wrapper).element.checked).toBe(false)
      expect(logsSwitch(wrapper).element.disabled).toBe(false)
      expect(wrapper.text()).toContain('Firewall log')
      expect(switchOf(wrapper).element.checked).toBe(false)
    })

    it('is off, and says to save an endpoint first, until one is saved', async () => {
      const wrapper = await open()
      expect(logsSwitch(wrapper).element.disabled).toBe(true)
      expect(logsHint(wrapper)).toBe('Save an endpoint first.')
    })

    it('says it takes effect only while the assistant is on', async () => {
      const off = await open(saved({ sendLogs: true, logsReady: false }))
      expect(logsSwitch(off).element.checked).toBe(true)
      expect(logsHint(off)).toBe('Takes effect while the AI assistant is on.')
      const on = await open(saved({ enabled: true, ready: true, sendLogs: true, logsReady: true }))
      expect(logsHint(on)).toBe('')
    })

    it('says what is sent and that nothing goes until someone presses Explain in the dialog', async () => {
      const text = (await open(saved())).text()
      expect(text).toContain(
        'When this is on, pressing Explain in the “Why was this blocked” dialog of a firewall log line sends that line to the endpoint as the Log page shows it: the time, both addresses, the ports, the protocol, the interfaces, and which rule or built-in check matched.',
      )
      expect(text).toContain('Nothing is sent until someone presses Explain in that dialog.')
      expect(text).toContain('Only lines still in memory can be explained.')
      expect(text).toContain('Whoever runs the endpoint can store and read what is sent.')
      expect(text).toContain('Removing the key or changing the endpoint turns this off.')
    })

    it('turns on and off by the saved settings alone without touching report or calling test', async () => {
      const wrapper = await open(saved({ keySet: true }))
      vi.mocked(api.ai.saveSettings).mockResolvedValue(saved({ keySet: true, sendLogs: true }))
      await logsSwitch(wrapper).setValue(true)
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: false,
        endpoint: ENDPOINT,
        model: MODEL,
        basedOn: STAMP,
        sendLogs: true,
      })
      expect(api.ai.test).not.toHaveBeenCalled()
      expect(logsSwitch(wrapper).element.checked).toBe(true)

      vi.mocked(api.ai.saveSettings).mockResolvedValue(saved({ keySet: true, sendLogs: false }))
      await logsSwitch(wrapper).setValue(false)
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenLastCalledWith({
        enabled: false,
        endpoint: ENDPOINT,
        model: MODEL,
        basedOn: STAMP,
        sendLogs: false,
      })
      expect(logsSwitch(wrapper).element.checked).toBe(false)
    })

    it('cannot turn on while the endpoint holds an edit that is not saved, but can turn off', async () => {
      const wrapper = await open(saved())
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(logsSwitch(wrapper).element.disabled).toBe(true)
      expect(logsHint(wrapper)).toBe('Save the changes first.')
      const on = await open(saved({ sendLogs: true }))
      await field(on, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(logsSwitch(on).element.disabled).toBe(false)
    })

    it('shows why it was refused and puts the switch back', async () => {
      const wrapper = await open(saved())
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(409, 'changed', [], 'settings_changed'),
      )
      await logsSwitch(wrapper).setValue(true)
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'These settings changed elsewhere. Check them and try again.',
      )
      expect(logsSwitch(wrapper).element.checked).toBe(false)
    })

    it('is said to turn off with the key, a new endpoint, and alongside status report summaries', async () => {
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
      const logsOnly = await open(saved({ keySet: true, sendLogs: true }))
      await button(logsOnly, 'Remove key').trigger('click')
      expect(ask).toHaveBeenCalledWith(
        expect.objectContaining({
          description:
            'The AI assistant and sending firewall log lines turn off. Older backups still hold the key, so revoke it at its provider too.',
        }),
      )
      await field(logsOnly, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(logsOnly.text()).toContain(
        'Saving a new endpoint turns sending firewall log lines off.',
      )

      const allThree = await open(
        saved({ keySet: true, enabled: true, ready: true, report: true, sendLogs: true }),
      )
      await button(allThree, 'Remove endpoint').trigger('click')
      expect(ask).toHaveBeenLastCalledWith(
        expect.objectContaining({
          description: expect.stringContaining(
            'The AI assistant, status report summaries and sending firewall log lines turn off, and the model and key go with it.',
          ) as string,
        }),
      )
      await field(allThree, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(allThree.text()).toContain(
        'Saving a new endpoint turns the assistant, status report summaries and sending firewall log lines off. Then load its models, pick one and turn the assistant on.',
      )
    })
  })

  describe('the model', () => {
    it('is chosen from the list once one is loaded, and the list can be put aside', async () => {
      const wrapper = await open(saved({ keySet: true }), loaded)
      const select = wrapper.get<HTMLSelectElement>('#ai-model')
      expect(select.findAll('option').map((o) => o.text())).toEqual([MODEL, OTHER])
      expect(select.element.value).toBe(MODEL)
      expect(wrapper.text()).toContain('Loaded ')

      await button(wrapper, 'Type a name instead').trigger('click')
      expect(field(wrapper, 'ai-model').element.tagName).toBe('INPUT')
      expect(field(wrapper, 'ai-model').element.value).toBe(MODEL)
      await field(wrapper, 'ai-model').setValue('acme/typed')
      await button(wrapper, 'Choose from the list').trigger('click')
      expect(wrapper.get<HTMLSelectElement>('#ai-model').findAll('option')).toHaveLength(3)
      expect(wrapper.get<HTMLSelectElement>('#ai-model').element.value).toBe('acme/typed')
    })

    it('keeps a saved model the list does not hold as the first choice, and says it is not listed', async () => {
      const wrapper = await open(saved({ model: 'acme/unlisted' }), loaded)
      const select = wrapper.get<HTMLSelectElement>('#ai-model')
      expect(select.findAll('option').map((o) => o.text())).toEqual([
        'acme/unlisted (not in the list)',
        MODEL,
        OTHER,
      ])
      expect(select.element.value).toBe('acme/unlisted')
    })

    it('is typed when the endpoint lists no models, and the card says so', async () => {
      const wrapper = await open(saved(), {
        models: [],
        state: 'unlisted',
        skipped: 0,
        truncated: false,
      })
      expect(field(wrapper, 'ai-model').element.tagName).toBe('INPUT')
      expect(wrapper.text()).toContain(
        "This endpoint does not list its models. Type the model's name.",
      )
      expect(hasButton(wrapper, 'Type a name instead')).toBe(false)
    })

    it('says an endpoint that listed nothing listed no models, and takes a typed name', async () => {
      const wrapper = await open(saved(), {
        models: [],
        state: 'listed',
        fetchedAt: '2026-12-09T10:00:00Z',
        skipped: 0,
        truncated: false,
      })
      expect(field(wrapper, 'ai-model').element.tagName).toBe('INPUT')
      expect(wrapper.text()).toContain("The endpoint listed no models. Type the model's name.")
      expect(wrapper.text()).not.toContain('Loaded')
    })

    it('says how many entries had names that cannot be used', async () => {
      let wrapper = await open(saved(), { ...loaded, skipped: 3 })
      expect(wrapper.text()).toContain('3 entries had names Ostiole cannot use.')
      wrapper = await open(saved(), { ...loaded, skipped: 1 })
      expect(wrapper.text()).toContain('1 entry had a name Ostiole cannot use.')
      wrapper = await open(saved(), loaded)
      expect(wrapper.text()).not.toContain('Ostiole cannot use')
    })
  })

  describe('Load models', () => {
    it('is off while the endpoint or the key has unsaved changes, and says to save first', async () => {
      const wrapper = await open(saved({ keySet: true }))
      expect(button(wrapper, 'Load models').element.disabled).toBe(false)
      expect(wrapper.text()).toContain(
        "Asks the endpoint for its models. It sees this router's address.",
      )

      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(button(wrapper, 'Load models').element.disabled).toBe(true)
      expect(wrapper.text()).toContain('Save the endpoint first.')
      await field(wrapper, 'ai-endpoint').setValue(ENDPOINT)
      expect(button(wrapper, 'Load models').element.disabled).toBe(false)

      await button(wrapper, 'Replace').trigger('click')
      await field(wrapper, 'ai-key').setValue('typed-key')
      expect(button(wrapper, 'Load models').element.disabled).toBe(true)
    })

    it('needs no key, and loads only when asked, then lists the names', async () => {
      const wrapper = await open(saved())
      expect(button(wrapper, 'Load models').element.disabled).toBe(false)
      vi.mocked(api.ai.refreshModels).mockResolvedValue(loaded)
      await button(wrapper, 'Load models').trigger('click')
      await flushPromises()
      expect(api.ai.refreshModels).toHaveBeenCalledTimes(1)
      const select = wrapper.get<HTMLSelectElement>('#ai-model')
      expect(select.findAll('option').map((o) => o.text())).toEqual([MODEL, OTHER])
      expect(wrapper.text()).toContain('Loaded ')
      expect(wrapper.text()).not.toContain('Models are not loaded.')
    })

    it('says an endpoint with no list has none, and shows the typed field', async () => {
      const wrapper = await open(saved())
      vi.mocked(api.ai.refreshModels).mockResolvedValue({
        models: [],
        state: 'unlisted',
        skipped: 0,
        truncated: false,
      })
      await button(wrapper, 'Load models').trigger('click')
      await flushPromises()
      expect(wrapper.text()).toContain(
        "This endpoint does not list its models. Type the model's name.",
      )
      expect(field(wrapper, 'ai-model').element.tagName).toBe('INPUT')
    })

    it('says the key was refused', async () => {
      const wrapper = await open(saved({ keySet: true }))
      vi.mocked(api.ai.refreshModels).mockRejectedValue(
        new ApiError(422, 'the endpoint refused the key', [], 'key_refused'),
      )
      await button(wrapper, 'Load models').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe('The endpoint refused the key.')
    })
  })

  describe('Test', () => {
    it('is off with unsaved changes, and says to save them', async () => {
      const wrapper = await open(saved())
      expect(button(wrapper, 'Test').element.disabled).toBe(false)
      await field(wrapper, 'ai-model').setValue(OTHER)
      expect(button(wrapper, 'Test').element.disabled).toBe(true)
      expect(wrapper.text()).toContain('Save the changes first.')
    })

    it.each([
      ['schema-effort', 'JSON schema'],
      ['schema-completion-effort', 'JSON schema'],
      ['schema', 'JSON schema'],
      ['object', 'JSON object'],
      ['prompt', 'none'],
    ] as const)('says the reply format found, %s', async (mode, words) => {
      const wrapper = await open(saved())
      vi.mocked(api.ai.test).mockResolvedValue({ ok: true, mode })
      vi.mocked(api.ai.settings).mockResolvedValue(saved({ mode, updated: 'T2' }))
      await button(wrapper, 'Test').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=status]').text()).toBe(
        `The endpoint answered. Reply format: ${words}.`,
      )
      expect(wrapper.text().includes('accepts no reply format')).toBe(mode === 'prompt')
      expect(api.ai.settings).toHaveBeenCalledTimes(2)
    })

    it('shows the saved format in words, and the warning for none', async () => {
      let wrapper = await open(saved({ mode: 'object' }))
      expect(wrapper.text()).toContain('Reply format: JSON object.')
      wrapper = await open(saved({ mode: 'prompt' }))
      expect(wrapper.text()).toContain(
        'This endpoint accepts no reply format. Answers rely on the model following instructions and fail more often.',
      )
    })

    it.each([
      ['auth', 'The endpoint refused the key.'],
      ['quota', 'The endpoint says the account is out of credit.'],
      ['model', 'The endpoint does not know this model, or its address is wrong.'],
      ['too_small', "The model's context is smaller than an answer needs."],
      [
        'request_refused',
        'The endpoint refused the request. The model may not accept this request or its reply token limit.',
      ],
      [
        'endpoint_refused',
        'This router does not send to that address. The router itself, loopback and link-local addresses are refused, and plain http only works for a private address.',
      ],
      ['timeout', 'The endpoint did not answer in time.'],
      ['upstream', 'The endpoint did not answer properly.'],
      ['canceled', 'The request was cancelled.'],
      ['certificate', SELF_SIGNED],
      ['bad_reply', 'The model answered, but not in the reply format. Try another model.'],
      ['unknown_host', "The endpoint's name does not resolve. Check its address."],
    ])('says a failed test, %s, in one sentence', async (reason, text) => {
      const wrapper = await open(saved({ enabled: true, ready: true, keySet: true }))
      vi.mocked(api.ai.test).mockResolvedValue({ ok: false, reason })
      await button(wrapper, 'Test').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=status]').text()).toBe(text)
      expect(api.ai.test).toHaveBeenCalledWith({ basedOn: STAMP })
      expect(switchOf(wrapper).element.checked).toBe(true)
    })

    it('names the stamp it was built from, and words a refusal by the key that is saved now', async () => {
      const wrapper = await open(saved(), loaded)
      // Another admin saved a key while this card was open.
      vi.mocked(api.ai.test).mockResolvedValue({ ok: false, reason: 'auth' })
      vi.mocked(api.ai.settings).mockResolvedValue(saved({ keySet: true, updated: 'T2' }))
      await button(wrapper, 'Test').trigger('click')
      await flushPromises()
      expect(api.ai.test).toHaveBeenCalledWith({ basedOn: STAMP })
      expect(wrapper.get('[role=status]').text()).toBe('The endpoint refused the key.')

      vi.mocked(api.ai.refreshModels).mockRejectedValue(
        new ApiError(422, 'refused', [], 'key_refused'),
      )
      await button(wrapper, 'Load models').trigger('click')
      await flushPromises()
      expect(api.ai.refreshModels).toHaveBeenCalledWith({ basedOn: 'T2' })
    })

    it('says the endpoint wants a key when it refused a test that sent none', async () => {
      const wrapper = await open(saved())
      vi.mocked(api.ai.test).mockResolvedValue({ ok: false, reason: 'auth' })
      await button(wrapper, 'Test').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=status]').text()).toBe('The endpoint wants a key.')
    })

    it('drops its result when a field changes', async () => {
      const wrapper = await open(saved())
      vi.mocked(api.ai.test).mockResolvedValue({ ok: false, reason: 'auth' })
      await button(wrapper, 'Test').trigger('click')
      await flushPromises()
      expect(wrapper.find('[role=status]').exists()).toBe(true)
      await field(wrapper, 'ai-model').setValue(OTHER)
      expect(wrapper.find('[role=status]').exists()).toBe(false)
    })
  })

  describe('Save', () => {
    it('has nothing to save until the endpoint, the key or the model changes', async () => {
      const wrapper = await open(saved({ keySet: true, enabled: true, ready: true }), loaded)
      expect(button(wrapper, 'Save').element.disabled).toBe(true)
      await wrapper.get('#ai-model').setValue(OTHER)
      expect(button(wrapper, 'Save').element.disabled).toBe(false)
      await wrapper.get('#ai-model').setValue(MODEL)
      expect(button(wrapper, 'Save').element.disabled).toBe(true)
      await field(wrapper, 'ai-endpoint').setValue(`${ENDPOINT}/`)
      expect(button(wrapper, 'Save').element.disabled).toBe(true)
    })

    it('says it sends a test request only when it leaves the assistant on', async () => {
      const hint = 'Sends a short test request to the endpoint.'
      const beside = (w: Wrapper) => must(button(w, 'Save').element.parentElement).textContent
      const on = await open(saved({ enabled: true, ready: true }), loaded)
      expect(beside(on)).not.toContain(hint)
      await on.get('#ai-model').setValue(OTHER)
      expect(beside(on)).toContain(hint)

      const off = await open(saved(), loaded)
      await off.get('#ai-model').setValue(OTHER)
      expect(beside(off)).not.toContain(hint)
    })

    it('sends the saved switch, the stamp and only what was typed', async () => {
      const wrapper = await open(saved({ keySet: true, enabled: true, ready: true }), loaded)
      await wrapper.get('#ai-model').setValue(OTHER)
      vi.mocked(api.ai.saveSettings).mockResolvedValue(
        saved({
          keySet: true,
          enabled: true,
          ready: true,
          model: OTHER,
          updated: 'T2',
        }),
      )
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: true,
        endpoint: ENDPOINT,
        model: OTHER,
        effort: 'low',
        basedOn: STAMP,
      })
      expect(button(wrapper, 'Save').element.disabled).toBe(true)

      await field(wrapper, 'ai-model').setValue(MODEL)
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(vi.mocked(api.ai.saveSettings).mock.calls[1]?.[0]).toMatchObject({
        basedOn: 'T2',
      })
    })

    it('shows a refused save and keeps what was typed', async () => {
      const wrapper = await open(saved({ enabled: true, ready: true }))
      await field(wrapper, 'ai-model').setValue(OTHER)
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(
          422,
          'the endpoint does not know this model, or its address is wrong',
          [],
          'model_refused',
        ),
      )
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'The endpoint does not know this model, or its address is wrong.',
      )
      expect(field(wrapper, 'ai-model').element.value).toBe(OTHER)
    })

    it('reads the settings again when they changed elsewhere, and drops what was typed', async () => {
      const wrapper = await open(saved({ keySet: true }))
      await field(wrapper, 'ai-endpoint').setValue(`${ENDPOINT}/other`)
      await field(wrapper, 'ai-key').setValue('typed-key')
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(409, 'the settings changed', [], 'settings_changed'),
      )
      vi.mocked(api.ai.settings).mockResolvedValue(
        saved({
          endpoint: OTHER_ENDPOINT,
          host: 'llm.example.net',
          updated: 'T3',
        }),
      )
      vi.mocked(api.ai.models).mockResolvedValue(none)
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'These settings changed elsewhere. Check them and try again.',
      )
      expect(field(wrapper, 'ai-endpoint').element.value).toBe(OTHER_ENDPOINT)
      expect(field(wrapper, 'ai-key').element.value).toBe('')
      expect(button(wrapper, 'Save').element.disabled).toBe(true)
    })

    it('reads the model list again with them, so it is the other endpoint that is shown', async () => {
      const wrapper = await open(saved(), loaded)
      expect(wrapper.get<HTMLSelectElement>('#ai-model').findAll('option')).toHaveLength(2)
      await field(wrapper, 'ai-model').setValue(OTHER)
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(409, 'the settings changed', [], 'settings_changed'),
      )
      vi.mocked(api.ai.settings).mockResolvedValue(
        saved({ endpoint: OTHER_ENDPOINT, updated: 'T3' }),
      )
      vi.mocked(api.ai.models).mockResolvedValue(none)
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(field(wrapper, 'ai-model').element.tagName).toBe('INPUT')
      expect(wrapper.text()).toContain('Models are not loaded.')
    })
  })

  describe('reasoning effort', () => {
    const effortOf = (wrapper: Wrapper) => wrapper.get<HTMLSelectElement>('#ai-effort')

    it('offers the endpoint default and three levels, low before a first save', async () => {
      const wrapper = await open()
      const select = effortOf(wrapper)
      expect(select.findAll('option').map((o) => [o.element.value, o.text()])).toEqual([
        ['default', 'Endpoint default'],
        ['low', 'Low'],
        ['medium', 'Medium'],
        ['high', 'High'],
      ])
      expect(select.element.value).toBe('low')
      expect(select.element.disabled).toBe(false)
      expect(wrapper.get('label[for=ai-effort]').text()).toBe('Reasoning effort')
      expect(must(select.element.parentElement).textContent).toContain(
        'Higher effort is slower and costs more.',
      )
    })

    it.each(['schema-effort', 'schema-completion-effort', 'schema', 'object', 'prompt'] as const)(
      'shows the saved effort and stays enabled with the %s format',
      async (mode) => {
        const wrapper = await open(saved({ enabled: true, ready: true, mode, effort: 'high' }))
        expect(effortOf(wrapper).element.value).toBe('high')
        expect(effortOf(wrapper).element.disabled).toBe(false)
        expect(wrapper.text()).not.toMatch(/effort is (not )?sent/i)
        expect(wrapper.text()).not.toMatch(/Reply format: [^.]*effort/)
      },
    )

    it('is a change to save, sent with the save, and says it tests while on', async () => {
      const wrapper = await open(saved({ keySet: true, enabled: true, ready: true }), loaded)
      await effortOf(wrapper).setValue('high')
      expect(button(wrapper, 'Save').element.disabled).toBe(false)
      expect(beside(wrapper, 'Save')).toContain('Sends a short test request to the endpoint.')
      await effortOf(wrapper).setValue('low')
      expect(button(wrapper, 'Save').element.disabled).toBe(true)
      await effortOf(wrapper).setValue('default')
      vi.mocked(api.ai.saveSettings).mockResolvedValue(
        saved({ keySet: true, enabled: true, ready: true, effort: 'default', updated: 'T2' }),
      )
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: true,
        endpoint: ENDPOINT,
        model: MODEL,
        effort: 'default',
        basedOn: STAMP,
      })
      expect(effortOf(wrapper).element.value).toBe('default')
      expect(button(wrapper, 'Save').element.disabled).toBe(true)
    })

    it('turns on with the effort picked, and says it saves it', async () => {
      const wrapper = await open(saved({ keySet: true }), loaded)
      await effortOf(wrapper).setValue('medium')
      expect(switchHint(wrapper)).toBe(
        'Saves the reasoning effort picked here and sends a short test request to the endpoint.',
      )
      await field(wrapper, 'ai-model').setValue(OTHER)
      expect(switchHint(wrapper)).toBe(
        'Saves the model and the reasoning effort picked here and sends a short test request to the endpoint.',
      )
      vi.mocked(api.ai.saveSettings).mockResolvedValue(
        saved({ enabled: true, ready: true, keySet: true, model: OTHER, effort: 'medium' }),
      )
      await switchOf(wrapper).setValue(true)
      await flushPromises()
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: true,
        endpoint: ENDPOINT,
        model: OTHER,
        effort: 'medium',
        basedOn: STAMP,
      })
      expect(effortOf(wrapper).element.value).toBe('medium')
    })

    it.each([
      [
        'high',
        "The model's context is smaller than an answer needs at this reasoning effort; try a lower effort.",
      ],
      [
        'medium',
        "The model's context is smaller than an answer needs at this reasoning effort; try a lower effort.",
      ],
      ['low', "The model's context is smaller than an answer needs."],
      ['default', "The model's context is smaller than an answer needs."],
    ] as const)(
      'points a too small model at %s to a lower effort when it is one',
      async (effort, text) => {
        const wrapper = await open(saved({ keySet: true, enabled: true, ready: true }), loaded)
        await effortOf(wrapper).setValue(effort)
        await field(wrapper, 'ai-model').setValue(OTHER)
        vi.mocked(api.ai.saveSettings).mockRejectedValue(
          new ApiError(422, 'too small', [], 'too_small'),
        )
        await button(wrapper, 'Save').trigger('click')
        await flushPromises()
        expect(wrapper.get('[role=alert]').text()).toBe(text)
        expect(effortOf(wrapper).element.value).toBe(effort)

        const tested = await open(saved({ keySet: true, enabled: true, ready: true, effort }))
        vi.mocked(api.ai.test).mockResolvedValue({ ok: false, reason: 'too_small' })
        await button(tested, 'Test').trigger('click')
        await flushPromises()
        expect(tested.get('[role=status]').text()).toBe(text)
      },
    )

    it('clears a test result when it changes', async () => {
      const wrapper = await open(saved({ keySet: true, enabled: true, ready: true }))
      vi.mocked(api.ai.test).mockResolvedValue({ ok: true, mode: 'object' })
      await button(wrapper, 'Test').trigger('click')
      await flushPromises()
      expect(wrapper.text()).toContain('The endpoint answered.')
      await effortOf(wrapper).setValue('high')
      expect(wrapper.text()).not.toContain('The endpoint answered.')
    })

    it('follows a read of the settings while untouched, and keeps a picked one', async () => {
      const ai = useAiStore()
      const wrapper = await open(saved())
      ai.settings = saved({ effort: 'medium', updated: 'T2' })
      await flushPromises()
      expect(effortOf(wrapper).element.value).toBe('medium')
      await effortOf(wrapper).setValue('high')
      ai.settings = saved({ effort: 'default', updated: 'T3' })
      await flushPromises()
      expect(effortOf(wrapper).element.value).toBe('high')
    })

    it('goes back to the saved effort when the settings changed elsewhere', async () => {
      const wrapper = await open(saved({ keySet: true, enabled: true, ready: true }))
      await effortOf(wrapper).setValue('high')
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(409, 'the settings changed', [], 'settings_changed'),
      )
      vi.mocked(api.ai.settings).mockResolvedValue(
        saved({ keySet: true, enabled: true, ready: true, effort: 'medium', updated: 'T3' }),
      )
      vi.mocked(api.ai.models).mockResolvedValue(none)
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'These settings changed elsewhere. Check them and try again.',
      )
      expect(effortOf(wrapper).element.value).toBe('medium')
      expect(button(wrapper, 'Save').element.disabled).toBe(true)
    })
  })

  describe('a new endpoint', () => {
    const turnsOff =
      'Saving a new endpoint turns the assistant off. Then load its models, pick one and turn it on.'

    it('says it turns the assistant off, only while it is on and the address differs', async () => {
      const on = await open(saved({ enabled: true, ready: true }), loaded)
      expect(on.text()).not.toContain(turnsOff)
      await field(on, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(on.text()).toContain(turnsOff)
      await field(on, 'ai-endpoint').setValue(ENDPOINT)
      expect(on.text()).not.toContain(turnsOff)

      const off = await open(saved(), loaded)
      await field(off, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(off.text()).not.toContain(turnsOff)
    })

    it('shows the models as not loaded while another address is typed, and gives the list back with the old one', async () => {
      const wrapper = await open(saved(), { ...loaded, skipped: 2, truncated: true })
      expect(wrapper.get<HTMLSelectElement>('#ai-model').findAll('option')).toHaveLength(2)
      expect(wrapper.text()).toContain('2 entries had names Ostiole cannot use.')
      expect(wrapper.text()).toContain('The list was cut short.')

      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(field(wrapper, 'ai-model').element.tagName).toBe('INPUT')
      expect(field(wrapper, 'ai-model').element.value).toBe(MODEL)
      expect(wrapper.text()).toContain('Models are not loaded.')
      expect(wrapper.text()).not.toContain('Loaded ')
      expect(wrapper.text()).not.toContain('Ostiole cannot use')
      expect(wrapper.text()).not.toContain('cut short')
      expect(hasButton(wrapper, 'Type a name instead')).toBe(false)

      await field(wrapper, 'ai-endpoint').setValue(ENDPOINT)
      expect(wrapper.get<HTMLSelectElement>('#ai-model').findAll('option')).toHaveLength(2)
    })

    it('says a list was cut short only when the router says so', async () => {
      const wrapper = await open(saved(), loaded)
      expect(wrapper.text()).not.toContain('cut short')
    })

    it('does not say a save asks the endpoint when the address changes', async () => {
      const wrapper = await open(saved({ enabled: true, ready: true }), loaded)
      await field(wrapper, 'ai-model').setValue(OTHER)
      expect(beside(wrapper, 'Save')).toContain('Sends a short test request to the endpoint.')
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      expect(beside(wrapper, 'Save')).not.toContain('Sends a short test request')
    })

    it('is saved with the assistant off, as the router answers', async () => {
      const wrapper = await open(saved({ enabled: true, ready: true, mode: 'object' }), loaded)
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      vi.mocked(api.ai.saveSettings).mockResolvedValue(
        saved({ endpoint: OTHER_ENDPOINT, host: 'llm.example.net', updated: 'T2' }),
      )
      vi.mocked(api.ai.models).mockResolvedValue(none)
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(switchOf(wrapper).element.checked).toBe(false)
      expect(wrapper.text()).not.toContain('Reply format')
      expect(field(wrapper, 'ai-endpoint').element.value).toBe(OTHER_ENDPOINT)
      expect(field(wrapper, 'ai-model').element.tagName).toBe('INPUT')
    })
  })

  describe('Remove endpoint', () => {
    it('is there once an endpoint is saved, and not before', async () => {
      expect(hasButton(await open(), 'Remove endpoint')).toBe(false)
      expect(hasButton(await open(saved()), 'Remove endpoint')).toBe(true)
    })

    it('asks first, then saves no endpoint with the assistant off, and the card is never set up again', async () => {
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
      const wrapper = await open(
        saved({ keySet: true, enabled: true, ready: true, mode: 'object' }),
        loaded,
      )
      vi.mocked(api.ai.saveSettings).mockResolvedValue({ ...nothing, updated: 'T2' })
      vi.mocked(api.ai.models).mockResolvedValue(none)
      await button(wrapper, 'Remove endpoint').trigger('click')
      await flushPromises()
      expect(ask).toHaveBeenCalledWith(
        expect.objectContaining({
          question: 'Remove the endpoint?',
          confirmLabel: 'Remove',
          description:
            'The AI assistant turns off, and the model and key go with it. Older backups still hold the key, so revoke it at its provider too.',
        }),
      )
      expect(api.ai.saveSettings).toHaveBeenCalledWith({
        enabled: false,
        endpoint: '',
        model: '',
        basedOn: STAMP,
      })
      expect(api.ai.test).not.toHaveBeenCalled()
      expect(field(wrapper, 'ai-endpoint').element.value).toBe('')
      expect(field(wrapper, 'ai-model').element.value).toBe('')
      expect(field(wrapper, 'ai-key').element.value).toBe('')
      expect(switchOf(wrapper).element.checked).toBe(false)
      expect(switchOf(wrapper).element.disabled).toBe(true)
      expect(hasButton(wrapper, 'Remove endpoint')).toBe(false)
      expect(hasButton(wrapper, 'Remove key')).toBe(false)
      expect(wrapper.text()).toContain('Models are not loaded.')
      expect(wrapper.text()).not.toContain('Reply format')
      expect(wrapper.find('[role=alert]').exists()).toBe(false)
    })

    it('says no word of a key when none is saved', async () => {
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
      const wrapper = await open(saved())
      await button(wrapper, 'Remove endpoint').trigger('click')
      await flushPromises()
      expect(ask).toHaveBeenCalledWith(
        expect.objectContaining({
          description: 'The AI assistant turns off, and the model goes with it.',
        }),
      )
    })

    it('names only what is saved', async () => {
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
      const said = async (over: Partial<AiSettingsReply>) => {
        ask.mockClear()
        await button(await open(saved(over)), 'Remove endpoint').trigger('click')
        await flushPromises()
        return (ask.mock.calls[0]?.[0] as { description: string }).description
      }
      expect(await said({ model: '' })).toBe('The AI assistant turns off.')
      expect(await said({ model: '', keySet: true })).toBe(
        'The AI assistant turns off, and the key goes with it. Older backups still hold the key, so revoke it at its provider too.',
      )
    })

    describe('for a settings file that cannot be read', () => {
      const damaged: AiSettingsReply = { ...nothing, damaged: true }

      it('says so, and offers Remove endpoint with nothing saved to remove', async () => {
        const wrapper = await open(damaged)
        expect(wrapper.text()).toContain(
          'The settings file could not be read. Remove endpoint clears it, and saving an endpoint replaces it.',
        )
        expect(hasButton(wrapper, 'Remove endpoint')).toBe(true)
        expect(switchOf(wrapper).element.disabled).toBe(true)
        expect(button(wrapper, 'Save').element.disabled).toBe(true)

        const fine = await open(nothing)
        expect(fine.text()).not.toContain('could not be read')
        expect(hasButton(fine, 'Remove endpoint')).toBe(false)
      })

      it('clears it once confirmed, and the notice and the button go', async () => {
        const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
        const wrapper = await open(damaged)
        vi.mocked(api.ai.saveSettings).mockResolvedValue({ ...nothing, updated: 'T2' })
        await button(wrapper, 'Remove endpoint').trigger('click')
        await flushPromises()
        expect(ask).toHaveBeenCalledWith(
          expect.objectContaining({
            question: 'Clear the unreadable settings?',
            confirmLabel: 'Clear',
            description:
              'The unreadable settings file is cleared. If it held a key, older backups may still hold it, so revoke it at its provider.',
          }),
        )
        expect(api.ai.saveSettings).toHaveBeenCalledWith({
          enabled: false,
          endpoint: '',
          model: '',
          basedOn: '',
        })
        expect(wrapper.text()).not.toContain('could not be read')
        expect(hasButton(wrapper, 'Remove endpoint')).toBe(false)
      })

      it('says nothing of the file when an endpoint is saved and the file reads', async () => {
        const wrapper = await open(saved())
        expect(wrapper.text()).not.toContain('could not be read')
      })
    })

    it('stays when the confirm is declined', async () => {
      vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
      const wrapper = await open(saved())
      await button(wrapper, 'Remove endpoint').trigger('click')
      await flushPromises()
      expect(api.ai.saveSettings).not.toHaveBeenCalled()
    })

    it('shows why it was refused and keeps what is saved', async () => {
      vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
      const wrapper = await open(saved())
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(409, 'changed', [], 'settings_changed'),
      )
      await button(wrapper, 'Remove endpoint').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'These settings changed elsewhere. Check them and try again.',
      )
      expect(field(wrapper, 'ai-endpoint').element.value).toBe(ENDPOINT)
    })
  })

  describe('failures', () => {
    it('shows the latest failure only, and none once an action works', async () => {
      const wrapper = await open(saved({ keySet: true }), loaded)
      await field(wrapper, 'ai-model').setValue(OTHER)
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(409, 'changed', [], 'settings_changed'),
      )
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toContain('changed elsewhere')

      vi.mocked(api.ai.refreshModels).mockRejectedValue(
        new ApiError(422, 'the endpoint refused the key', [], 'key_refused'),
      )
      await button(wrapper, 'Load models').trigger('click')
      await flushPromises()
      expect(wrapper.findAll('[role=alert]')).toHaveLength(1)
      expect(wrapper.get('[role=alert]').text()).toBe('The endpoint refused the key.')

      vi.mocked(api.ai.refreshModels).mockResolvedValue(loaded)
      await button(wrapper, 'Load models').trigger('click')
      await flushPromises()
      expect(wrapper.find('[role=alert]').exists()).toBe(false)
    })

    it.each([
      ['model_refused', 'The endpoint does not know this model, or its address is wrong.'],
      ['too_small', "The model's context is smaller than an answer needs."],
      [
        'request_refused',
        'The endpoint refused the request. The model may not accept this request or its reply token limit.',
      ],
      ['quota', 'The endpoint says the account is out of credit.'],
    ])('says a refused save, %s, as the test would', async (code, text) => {
      const wrapper = await open(saved({ enabled: true, ready: true }), loaded)
      await field(wrapper, 'ai-model').setValue(OTHER)
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(code === 'quota' ? 502 : 422, 'server words; with a semicolon', [], code),
      )
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      const said = wrapper.get('[role=alert]').text()
      expect(said).toBe(code === 'quota' ? `${text} Nothing was saved.` : text)
      expect(said).not.toContain(';')
    })

    it('says a save the model answered in the wrong shape, and one whose address has no host', async () => {
      const wrapper = await open(saved({ enabled: true, ready: true }), loaded)
      await field(wrapper, 'ai-model').setValue(OTHER)
      vi.mocked(api.ai.saveSettings).mockRejectedValueOnce(
        new ApiError(422, 'the model answered, but not with one JSON object', [], 'bad_reply'),
      )
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'The model answered, but not in the reply format. Try another model.',
      )
      vi.mocked(api.ai.saveSettings).mockRejectedValueOnce(
        new ApiError(
          502,
          'the endpoint name does not resolve; nothing was saved',
          [],
          'unknown_host',
        ),
      )
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        "The endpoint's name does not resolve. Check its address. Nothing was saved.",
      )
    })

    it('adds the status the endpoint answered to an upstream failure, when the router read one', async () => {
      const wrapper = await open(saved({ enabled: true, ready: true }), loaded)
      vi.mocked(api.ai.refreshModels).mockRejectedValueOnce(
        new ApiError(
          502,
          'could not load the endpoint models: the endpoint did not answer properly: upstream HTTP 503 (request req-1.a_b)',
          [],
          'upstream',
        ),
      )
      await button(wrapper, 'Load models').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'The endpoint did not answer properly. It answered HTTP 503 (request req-1.a_b).',
      )

      await field(wrapper, 'ai-model').setValue(OTHER)
      vi.mocked(api.ai.saveSettings).mockRejectedValueOnce(
        new ApiError(
          502,
          'the endpoint did not answer properly: upstream HTTP 405; nothing was saved',
          [],
          'upstream',
        ),
      )
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'The endpoint did not answer properly. It answered HTTP 405. Nothing was saved.',
      )

      vi.mocked(api.ai.refreshModels).mockRejectedValueOnce(
        new ApiError(502, 'the endpoint did not answer properly', [], 'upstream'),
      )
      await field(wrapper, 'ai-model').setValue(MODEL)
      await button(wrapper, 'Load models').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe('The endpoint did not answer properly.')
    })

    it('says a 502 of a save left nothing saved, and the typed values stay', async () => {
      const wrapper = await open(saved({ enabled: true, ready: true }), loaded)
      await field(wrapper, 'ai-model').setValue(OTHER)
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(502, 'the endpoint did not answer in time; nothing was saved', [], 'timeout'),
      )
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'The endpoint did not answer in time. Nothing was saved.',
      )
      expect(field(wrapper, 'ai-model').element.value).toBe(OTHER)
    })

    it('says an address the router will not send to in the same words as the test', async () => {
      const wrapper = await open()
      await field(wrapper, 'ai-endpoint').setValue('http://203.0.113.5/v1')
      vi.mocked(api.ai.saveSettings).mockRejectedValue(
        new ApiError(
          422,
          'plain http is allowed only to a private address; use https',
          [],
          'endpoint_refused',
        ),
      )
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'This router does not send to that address. The router itself, loopback and link-local addresses are refused, and plain http only works for a private address.',
      )
    })

    it('says the endpoint wants a key, not that it refused one, when no key went with the call', async () => {
      const unauthorised = () =>
        new ApiError(422, 'the endpoint refused the key', [], 'key_refused')

      // Load models with nothing saved, and with a key saved.
      let wrapper = await open(saved())
      vi.mocked(api.ai.refreshModels).mockRejectedValue(unauthorised())
      await button(wrapper, 'Load models').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe('The endpoint wants a key.')
      wrapper = await open(saved({ keySet: true }))
      await button(wrapper, 'Load models').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe('The endpoint refused the key.')

      // A save of another endpoint with no key typed sends none, though one is saved.
      wrapper = await open(saved({ keySet: true, enabled: true, ready: true }))
      await field(wrapper, 'ai-endpoint').setValue(OTHER_ENDPOINT)
      vi.mocked(api.ai.saveSettings).mockRejectedValue(unauthorised())
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'The endpoint wants a key. Nothing was saved.'.replace(' Nothing was saved.', ''),
      )
      // With a key typed it was sent.
      await field(wrapper, 'ai-key').setValue('typed-key')
      await button(wrapper, 'Save').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe('The endpoint refused the key.')
    })

    describe('when another admin got in first', () => {
      const elsewhere = saved({
        endpoint: OTHER_ENDPOINT,
        host: 'llm.example.net',
        model: OTHER,
        updated: 'T2',
      })

      it.each([
        ['Test', 'settings_changed', 'test'],
        ['Test', 'not_set_up', 'test'],
        ['Load models', 'settings_changed', 'refreshModels'],
        ['Load models', 'no_endpoint', 'refreshModels'],
      ] as const)(
        'reads the settings and the list again after %s, %s',
        async (label, code, call) => {
          const wrapper = await open(saved({ keySet: true }), loaded)
          vi.mocked(api.ai[call]).mockRejectedValue(new ApiError(409, 'moved', [], code))
          vi.mocked(api.ai.settings).mockResolvedValue(elsewhere)
          vi.mocked(api.ai.models).mockResolvedValue(none)
          await button(wrapper, label).trigger('click')
          await flushPromises()
          expect(api.ai.settings).toHaveBeenCalledTimes(2)
          expect(api.ai.models).toHaveBeenCalledTimes(2)
          expect(wrapper.get('[role=alert]').text()).toBe(
            'These settings changed elsewhere. Check them and try again.',
          )
          expect(field(wrapper, 'ai-endpoint').element.value).toBe(OTHER_ENDPOINT)
          expect(field(wrapper, 'ai-model').element.tagName).toBe('INPUT')
          expect(field(wrapper, 'ai-model').element.value).toBe(OTHER)
          expect(wrapper.text()).toContain('Models are not loaded.')
          expect(wrapper.find('[role=status]').exists()).toBe(false)
        },
      )

      it('shows the settings that are there when the endpoint was removed meanwhile', async () => {
        const wrapper = await open(saved(), loaded)
        vi.mocked(api.ai.test).mockRejectedValue(new ApiError(409, 'gone', [], 'not_set_up'))
        vi.mocked(api.ai.settings).mockResolvedValue({ ...nothing, updated: 'T2' })
        vi.mocked(api.ai.models).mockResolvedValue(none)
        await button(wrapper, 'Test').trigger('click')
        await flushPromises()
        expect(field(wrapper, 'ai-endpoint').element.value).toBe('')
        expect(hasButton(wrapper, 'Remove endpoint')).toBe(false)
        expect(switchOf(wrapper).element.disabled).toBe(true)
      })
    })

    it('says the models are being loaded already, on a second press', async () => {
      const wrapper = await open(saved())
      vi.mocked(api.ai.refreshModels).mockRejectedValue(
        Object.assign(new ApiError(429, 'busy', [], 'models_busy'), { retryAfter: 5 }),
      )
      await button(wrapper, 'Load models').trigger('click')
      await flushPromises()
      expect(wrapper.get('[role=alert]').text()).toBe(
        'The models are already being loaded. Try again in a moment.',
      )
    })
  })

  describe('while it works', () => {
    it('keeps the endpoint, key and model fields as they are until the answer', async () => {
      const wrapper = await open(saved({ keySet: true }), loaded)
      await field(wrapper, 'ai-model').setValue(OTHER)
      vi.mocked(api.ai.saveSettings).mockReturnValue(new Promise(() => {}))
      await button(wrapper, 'Save').trigger('click')
      expect(field(wrapper, 'ai-endpoint').element.disabled).toBe(true)
      expect(field(wrapper, 'ai-key').element.disabled).toBe(true)
      expect(field(wrapper, 'ai-model').element.disabled).toBe(true)
      expect(field(wrapper, 'ai-effort').element.disabled).toBe(true)
    })
  })

  describe('plain http', () => {
    it('says the saved endpoint uses it when another address is typed over it', async () => {
      const wrapper = await open(
        saved({ endpoint: 'http://192.0.2.10:8080/v1', host: '192.0.2.10:8080', plainHttp: true }),
      )
      expect(wrapper.text()).toContain('This endpoint uses plain http.')
      await field(wrapper, 'ai-endpoint').setValue(ENDPOINT)
      expect(wrapper.text()).toContain('The saved endpoint uses plain http.')
      await field(wrapper, 'ai-endpoint').setValue('http://192.0.2.11/v1')
      expect(wrapper.text()).toContain('This endpoint uses plain http.')
      expect(wrapper.text()).not.toContain('The saved endpoint uses plain http.')
    })
  })

  describe('Load models, with only a key typed', () => {
    it('says to save the changes, not the endpoint', async () => {
      const wrapper = await open(saved({ keySet: true }))
      await button(wrapper, 'Replace').trigger('click')
      await field(wrapper, 'ai-key').setValue('typed-key')
      expect(button(wrapper, 'Load models').element.disabled).toBe(true)
      expect(beside(wrapper, 'Load models')).toContain('Save the changes first.')
      expect(beside(wrapper, 'Load models')).not.toContain('Save the endpoint first.')
    })
  })
})
