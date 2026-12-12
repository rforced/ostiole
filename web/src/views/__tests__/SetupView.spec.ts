import { flushPromises, mount } from '@vue/test-utils'
import type { VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'

import { ApiError, api } from '@/lib/api'
import { sessionOf } from '@/test/fixtures'
import { useAuthStore } from '@/stores/auth'
import SetupView from '@/views/SetupView.vue'

vi.mock('@/lib/api', () => ({
  api: { setup: { status: vi.fn(), create: vi.fn() } },
  ApiError: class ApiError extends Error {
    status: number
    constructor(status: number, message: string) {
      super(message)
      this.status = status
    }
  },
}))

const PASSWORD = 'correct horse battery'
const CODE = 'ABCD-EFGH-JKMN'

async function page(path = '/setup', codeOnFile: boolean | null = true) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/setup', component: SetupView },
      { path: '/', component: { template: '<p />' } },
    ],
  })
  await router.push(path)
  await router.isReady()
  const auth = useAuthStore()
  auth.setupNeeded = true
  auth.setupCodeOnFile = codeOnFile
  const wrapper = mount(SetupView, {
    global: { plugins: [router], stubs: { ThemeToggle: true } },
  })
  await flushPromises()
  return { wrapper, router, auth }
}

const codeField = (wrapper: VueWrapper) => wrapper.get<HTMLInputElement>('#setup-code')

const create = (wrapper: VueWrapper) =>
  wrapper.findAll('button').find((b) => b.text() === 'Create account and sign in')

async function fillAccount(wrapper: VueWrapper) {
  await wrapper.get('#password').setValue(PASSWORD)
  await wrapper.get('#confirm').setValue(PASSWORD)
}

beforeEach(() => {
  setActivePinia(createPinia())
  vi.clearAllMocks()
  vi.mocked(api.setup.status).mockResolvedValue({ needed: true, code: true })
})

describe('the setup code', () => {
  it('is the first field, with its hint, when a code is on file', async () => {
    const { wrapper } = await page()
    const labels = wrapper.findAll('label').map((l) => l.text())
    expect(labels.slice(0, 2)).toEqual(['Setup code', 'Username'])
    expect(wrapper.text()).toContain('Printed at the end of the install, twelve characters.')
    expect(wrapper.find('[role="note"]').exists()).toBe(false)
  })

  it('says how to get one in place of the hint when none is on file', async () => {
    const { wrapper } = await page('/setup', false)
    expect(wrapper.get('[role="note"]').text()).toBe(
      'Run ostiole setup-code on the router to get a code.',
    )
    expect(wrapper.get('[role="note"] code').text()).toBe('ostiole setup-code')
    expect(wrapper.text()).not.toContain('Printed at the end')
    expect(wrapper.find('#setup-code').exists()).toBe(true)
  })

  it('waits for twelve characters, with or without hyphens and spaces', async () => {
    const { wrapper } = await page()
    await fillAccount(wrapper)
    for (const [typed, ok] of [
      ['', false],
      ['ABCD-EFGH', false],
      ['ABCD-EFGH-JKMNP', false],
      ['ABCDEFGHJKMN', true],
      [CODE, true],
      ['abcd efgh jkmn', true],
      [' ABCD - EFGH - JKMN ', true],
    ] as const) {
      await codeField(wrapper).setValue(typed)
      expect(create(wrapper)?.attributes('disabled') === undefined, typed).toBe(ok)
    }
  })

  it('goes to the router with the account, as typed', async () => {
    vi.mocked(api.setup.create).mockResolvedValue(sessionOf({ username: 'admin', role: 'admin' }))
    const { wrapper, router } = await page()
    await codeField(wrapper).setValue(' abcd efgh jkmn ')
    await wrapper.get('#username').setValue('admin')
    await fillAccount(wrapper)
    await wrapper.get('form').trigger('submit')
    await flushPromises()
    expect(api.setup.create).toHaveBeenCalledWith('admin', PASSWORD, 'abcd efgh jkmn')
    expect(router.currentRoute.value.path).toBe('/')
  })

  it('shows what the router refused and stays on the page', async () => {
    vi.mocked(api.setup.create).mockRejectedValue(
      new ApiError(403, 'setup code is wrong or missing'),
    )
    const { wrapper, router } = await page()
    await codeField(wrapper).setValue(CODE)
    await fillAccount(wrapper)
    await wrapper.get('form').trigger('submit')
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toBe('setup code is wrong or missing')
    expect(router.currentRoute.value.path).toBe('/setup')
    expect(codeField(wrapper).element.value).toBe(CODE)
  })
})

describe('a code in the address', () => {
  it('fills the field at first load and takes the fragment out of the address', async () => {
    const { wrapper, router } = await page(`/setup#code=${CODE}`)
    expect(codeField(wrapper).element.value).toBe(CODE)
    expect(router.currentRoute.value.fullPath).toBe('/setup')
    expect(api.setup.status).not.toHaveBeenCalled()
  })

  it('asks again whether a code is on file when it was told none was', async () => {
    const { wrapper, auth } = await page(`/setup#code=${CODE}`, false)
    expect(api.setup.status).toHaveBeenCalledTimes(1)
    expect(auth.setupCodeOnFile).toBe(true)
    expect(wrapper.find('[role="note"]').exists()).toBe(false)
    expect(wrapper.text()).toContain('Printed at the end of the install')
  })

  it('keeps the notice when the router still has no code', async () => {
    vi.mocked(api.setup.status).mockResolvedValue({
      needed: true,
      code: false,
    })
    const { wrapper } = await page(`/setup#code=${CODE}`, false)
    expect(codeField(wrapper).element.value).toBe(CODE)
    expect(wrapper.find('[role="note"]').exists()).toBe(true)
  })

  it('fills the field when pasted into a tab that already shows the page', async () => {
    const { wrapper, router } = await page('/setup', false)
    expect(api.setup.status).not.toHaveBeenCalled()
    await router.push({ path: '/setup', hash: `#code=${CODE}` })
    await flushPromises()
    expect(codeField(wrapper).element.value).toBe(CODE)
    expect(router.currentRoute.value.fullPath).toBe('/setup')
    expect(api.setup.status).toHaveBeenCalledTimes(1)
    expect(wrapper.find('[role="note"]').exists()).toBe(false)
  })

  it('leaves a fragment that carries no code alone', async () => {
    const { wrapper, router } = await page('/setup#other')
    expect(codeField(wrapper).element.value).toBe('')
    expect(router.currentRoute.value.hash).toBe('#other')
  })

  it('takes an empty code out of the address and leaves the field empty', async () => {
    const { wrapper, router } = await page('/setup#code=')
    expect(codeField(wrapper).element.value).toBe('')
    expect(router.currentRoute.value.hash).toBe('')
  })
})
