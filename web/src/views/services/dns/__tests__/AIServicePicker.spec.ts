import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'

import type { AIService } from '@/lib/types.gen'
import AIServicePicker from '@/views/services/dns/AIServicePicker.vue'

const SERVICES: AIService[] = [
  { id: 'chatgpt', name: 'ChatGPT', kind: 'assistant', domains: ['chatgpt.com'] },
  {
    id: 'gemini',
    name: 'Gemini',
    kind: 'assistant',
    domains: ['gemini.google.com'],
    note: 'Gemini inside Google Search, Gmail and Android stays.',
  },
  { id: 'openai_api', name: 'OpenAI API', kind: 'developer', domains: ['api.openai.com'] },
]

function picker(picked: string[], saved: string[] = []) {
  const wrapper = mount(AIServicePicker, {
    props: {
      services: SERVICES,
      saved,
      modelValue: picked,
      'onUpdate:modelValue': (v: string[]) => wrapper.setProps({ modelValue: v }),
    },
  })
  return wrapper
}

const box = (wrapper: ReturnType<typeof picker>, id: string) =>
  wrapper.get<HTMLInputElement>(`#ai-service-${id}`)
const value = (wrapper: ReturnType<typeof picker>) => wrapper.props('modelValue')

describe('AIServicePicker', () => {
  it('groups the services and ticks the picked ones', () => {
    const wrapper = picker(['openai_api'])
    expect(wrapper.findAll('legend').map((l) => l.text())).toEqual([
      'Assistants',
      'Developer tools and APIs',
    ])
    expect(box(wrapper, 'chatgpt').element.checked).toBe(false)
    expect(box(wrapper, 'openai_api').element.checked).toBe(true)
    expect(wrapper.text()).toContain('gemini.google.com')
    expect(wrapper.text()).toContain('Gemini inside Google Search, Gmail and Android stays.')
  })

  it('adds in the order ticked', async () => {
    const wrapper = picker([])
    await box(wrapper, 'gemini').setValue(true)
    await box(wrapper, 'chatgpt').setValue(true)
    expect(value(wrapper)).toEqual(['gemini', 'chatgpt'])
    await box(wrapper, 'gemini').setValue(false)
    expect(value(wrapper)).toEqual(['chatgpt'])
  })

  // A saved order the table does not have survives a box put back.
  it('keeps the saved order through a box put back', async () => {
    const wrapper = picker(['openai_api', 'chatgpt'], ['openai_api', 'chatgpt'])
    await box(wrapper, 'openai_api').setValue(false)
    expect(value(wrapper)).toEqual(['chatgpt'])
    await box(wrapper, 'openai_api').setValue(true)
    expect(value(wrapper)).toEqual(['openai_api', 'chatgpt'])
  })

  it('shows a service this release no longer has, so it can be unticked', async () => {
    const wrapper = picker(['retired_ai', 'chatgpt'], ['retired_ai', 'chatgpt'])
    expect(wrapper.findAll('legend').map((l) => l.text())).toContain('No longer in this release')
    expect(box(wrapper, 'retired_ai').element.checked).toBe(true)
    await box(wrapper, 'retired_ai').setValue(false)
    expect(value(wrapper)).toEqual(['chatgpt'])
    expect(wrapper.find('#ai-service-retired_ai').exists()).toBe(false)
  })
})
