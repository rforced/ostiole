import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { AIService, BlockList } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'
import { configOf } from '@/test/fixtures'
import BlockListDialog from '@/views/services/dns/BlockListDialog.vue'

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api')
  return {
    ...actual,
    api: { ...actual.api, blocking: { ...actual.api.blocking, catalog: vi.fn() } },
  }
})

// The dialog itself teleports; the form inside it is what is under test.
const stubs = {
  AppDialog: {
    props: ['open', 'title', 'description'],
    template: '<div><slot /><slot name="footer" /></div>',
  },
}

describe('BlockListDialog', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.mocked(api.blocking.catalog).mockResolvedValue([])
  })

  it('reopens a list as saved and leaves an untouched save alone', async () => {
    const config = useConfigStore()
    const cfg = configOf({
      version: 12,
      zones: [],
      interfaces: [],
      rules: [],
      blocking: {
        enabled: true,
        lists: [{ name: 'ads', enabled: true, url: 'https://lists.example.net/ads.txt' }],
        enforce: {},
      },
    })
    config.saved = cfg
    config.replaceDraft(cfg)
    const wrapper = mount(BlockListDialog, {
      props: { open: true, list: config.blockLists[0] },
      global: { stubs },
    })
    await flushPromises()
    expect(wrapper.get<HTMLInputElement>('#bl-refresh').element.value).toBe('')
    await wrapper.get('form').trigger('submit')
    expect(config.dirty).toBe(false)
  })

  describe('a list of AI services', () => {
    const SERVICES: AIService[] = [
      { id: 'chatgpt', name: 'ChatGPT', kind: 'assistant', domains: ['chatgpt.com'] },
      { id: 'poe', name: 'Poe', kind: 'assistant', domains: ['poe.com'] },
    ]

    function setup(lists: BlockList[]) {
      const config = useConfigStore()
      const cfg = configOf({ blocking: { enabled: true, lists, enforce: {} } })
      config.saved = JSON.parse(JSON.stringify(cfg)) as typeof cfg
      config.replaceDraft(cfg)
      return config
    }

    it('starts from the menu with a free name and saves only what was ticked', async () => {
      const config = setup([{ name: 'ai_services', enabled: true, aiServices: ['poe'] }])
      const wrapper = mount(BlockListDialog, {
        props: { open: true, list: null, services: SERVICES },
        global: { stubs },
      })
      await flushPromises()
      await wrapper.get('#bl-catalog').setValue(':ai-services')
      expect(wrapper.get<HTMLInputElement>('#bl-name').element.value).toBe('ai_services_2')
      expect(wrapper.find('#bl-url').exists()).toBe(false)
      expect(wrapper.find('#bl-format').exists()).toBe(false)

      await wrapper.get('form').trigger('submit')
      expect(wrapper.text()).toContain('Tick at least one AI service.')

      await wrapper.get('#ai-service-chatgpt').setValue(true)
      await wrapper.get('form').trigger('submit')
      expect(config.blockLists[1]).toEqual({
        name: 'ai_services_2',
        description: 'AI services',
        enabled: true,
        aiServices: ['chatgpt'],
      })
    })

    it('reopens as saved and leaves an untouched save alone', async () => {
      const config = setup([
        { name: 'ai', description: 'Chat', enabled: true, aiServices: ['poe', 'chatgpt'] },
      ])
      const wrapper = mount(BlockListDialog, {
        props: { open: true, list: config.blockLists[0], services: SERVICES },
        global: { stubs },
      })
      await flushPromises()
      expect(wrapper.find('#bl-url').exists()).toBe(false)
      expect(wrapper.get<HTMLInputElement>('#ai-service-poe').element.checked).toBe(true)
      await wrapper.get('#ai-service-poe').setValue(false)
      await wrapper.get('#ai-service-poe').setValue(true)
      await wrapper.get('form').trigger('submit')
      expect(config.dirty).toBe(false)
    })

    it('goes back to a fetched list when the menu goes back to Choose', async () => {
      setup([])
      vi.mocked(api.blocking.catalog).mockResolvedValue([
        {
          name: 'ads',
          title: 'Ads',
          description: '',
          url: 'https://lists.example.net/ads.txt',
          format: 'hosts',
          category: 'Ads',
          names: 10,
        },
      ])
      const wrapper = mount(BlockListDialog, {
        props: { open: true, list: null, services: SERVICES },
        global: { stubs },
      })
      await flushPromises()
      await wrapper.get('#bl-catalog').setValue(':ai-services')
      expect(wrapper.find('#bl-url').exists()).toBe(false)
      await wrapper.get('#bl-catalog').setValue('')
      expect(wrapper.find('#bl-url').exists()).toBe(true)
      expect(wrapper.get<HTMLInputElement>('#bl-name').element.value).toBe('')
      await wrapper.get('#bl-catalog').setValue(':ai-services')
      await wrapper.get('#bl-catalog').setValue('ads')
      expect(wrapper.get<HTMLInputElement>('#bl-url').element.value).toBe(
        'https://lists.example.net/ads.txt',
      )
    })

    // The draft's list is not the saved one once a first visit changed it.
    it('puts a box back in the saved order on a later visit', async () => {
      const config = setup([{ name: 'ai', enabled: true, aiServices: ['poe', 'chatgpt'] }])
      const visit = async (box: string, on: boolean) => {
        const wrapper = mount(BlockListDialog, {
          props: { open: true, list: config.blockLists[0], services: SERVICES },
          global: { stubs },
        })
        await flushPromises()
        await wrapper.get(`#ai-service-${box}`).setValue(on)
        await wrapper.get('form').trigger('submit')
        wrapper.unmount()
      }
      await visit('poe', false)
      expect(config.blockLists[0]?.aiServices).toEqual(['chatgpt'])
      await visit('poe', true)
      expect(config.dirty).toBe(false)
    })

    it('says why the services could not be read', async () => {
      const config = setup([{ name: 'ai', enabled: true, aiServices: ['poe'] }])
      const wrapper = mount(BlockListDialog, {
        props: {
          open: true,
          list: config.blockLists[0],
          servicesError: 'the router did not answer',
        },
        global: { stubs },
      })
      await flushPromises()
      expect(wrapper.text()).toContain('The AI services did not load: the router did not answer')
      expect(wrapper.find('#ai-service-poe').exists()).toBe(false)
    })
  })
})
