import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'

import RefreshButton from '@/components/RefreshButton.vue'

describe('RefreshButton', () => {
  it('says only its label, and that it is busy while its loader runs', async () => {
    const wrapper = mount(RefreshButton, { props: { label: 'Check now', busyLabel: 'Checking…' } })
    const button = wrapper.get('button')
    expect(button.text()).toBe('Check now')
    expect(button.attributes('disabled')).toBeUndefined()

    await button.trigger('click')
    expect(wrapper.emitted('click')).toHaveLength(1)

    await wrapper.setProps({ busy: true })
    expect(button.text()).toBe('Checking…')
    expect(button.attributes('disabled')).toBeDefined()
    expect(button.attributes('aria-busy')).toBe('true')
  })

  it('is off for a reason of its own without reading as busy', () => {
    const wrapper = mount(RefreshButton, { props: { disabled: true } })
    expect(wrapper.get('button').attributes('disabled')).toBeDefined()
    expect(wrapper.get('button').text()).toBe('Refresh')
  })
})
