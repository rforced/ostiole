import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'

import { useAuthStore } from '@/stores/auth'
import { sessionOf } from '@/test/fixtures'
import GeneralPage from '@/views/system/GeneralPage.vue'

const stubs = {
  ManagementSection: true,
  FetchedAliasesSection: true,
  LogsSection: true,
  AiAssistantSection: true,
}

describe('GeneralPage', () => {
  beforeEach(() => setActivePinia(createPinia()))

  // Only an admin sees or changes the assistant's settings and key.
  it('shows the AI assistant to an admin and to nobody else', () => {
    const roles = { admin: true, operator: false, viewer: false }
    for (const [role, shown] of Object.entries(roles)) {
      useAuthStore().user = sessionOf({ username: role, role })
      const wrapper = mount(GeneralPage, { global: { stubs } })
      expect(wrapper.findComponent({ name: 'AiAssistantSection' }).exists()).toBe(shown)
    }
  })
})
