import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'

import { api } from '@/lib/api'
import type { Applied } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import RevisionsSection from '@/views/system/RevisionsSection.vue'
import { configOf, draftOf, fixture, must, sessionOf } from '@/test/fixtures'

vi.mock('@/lib/api', () => ({
  api: { config: { revisions: vi.fn(), revision: vi.fn(), diff: vi.fn(), applied: vi.fn() } },
}))

const draft = (system = {}) =>
  configOf({ version: 3, system, zones: [], interfaces: [], rules: [] })

function open(system: object) {
  const config = useConfigStore()
  config.replaceDraft(draft(system))
  const wrapper = mount(RevisionsSection, { global: { stubs: { ChangeList: true } } })
  return { wrapper, config, keep: wrapper.get<HTMLInputElement>('#rev-keep') }
}

describe('RevisionsSection retention', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.mocked(api.config.revisions).mockResolvedValue([])
  })

  it('shows the default when the configuration sets none', () => {
    expect(open({}).keep.element.value).toBe('20')
  })

  it('writes a changed limit into the draft', async () => {
    const { config, keep } = open({})
    await keep.setValue(5)
    expect(draftOf(config).system.keepRevisions).toBe(5)
  })

  // An empty field and the default mean the same thing, and neither belongs
  // in the configuration: "" would not even unmarshal as a number.
  it('leaves the setting out for the default or an empty field', async () => {
    const { config, keep } = open({ keepRevisions: 5 })
    await keep.setValue(20)
    expect(draftOf(config).system.keepRevisions).toBeUndefined()
    await keep.setValue(5)
    await keep.setValue('')
    expect(draftOf(config).system.keepRevisions).toBeUndefined()
  })

  // Loading a revision or a backup replaces the draft wholesale; the field
  // has to follow it rather than keep showing the old number.
  it('follows a draft that is replaced', async () => {
    const { config, keep } = open({ keepRevisions: 5 })
    expect(keep.element.value).toBe('5')
    config.replaceDraft(draft({ keepRevisions: 50 }))
    await nextTick()
    expect(keep.element.value).toBe('50')
  })
})

describe('RevisionsSection compare', () => {
  const revisions = [
    { id: '20260922T040539.652337697Z', time: '2026-09-22T04:05:39Z', size: 8108 },
    { id: '20260922T034544.783025712Z', time: '2026-09-22T03:45:44Z', size: 7958 },
    { id: '20260922T010707.523171227Z', time: '2026-09-22T01:07:07Z', size: 7988 },
  ]

  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.mocked(api.config.revisions).mockResolvedValue(revisions)
    vi.mocked(api.config.diff).mockResolvedValue([])
  })

  // The body as the reader sees it: a revision's id, or "changes" for the
  // row that spans the table, and a cell count that has to fit the header.
  function body(wrapper: VueWrapper) {
    return wrapper.findAll('tbody tr').map((tr) => {
      const cells = tr.findAll('td')
      const first = cells[0]
      if (cells.length === 1 && first?.attributes('colspan') === '4') return 'changes'
      const id = revisions.find((r) => tr.text().includes(r.id))?.id
      return cells.length === 4 && !first?.attributes('colspan') ? id : `broken: ${tr.html()}`
    })
  }

  // Opening one compare after another used to stitch a revision into the
  // changes row of another, when the table was a transition group and both
  // rows of a revision had the same key.
  it('keeps every row whole as compares open and close', async () => {
    const config = useConfigStore()
    config.replaceDraft(draft({}))
    const wrapper = mount(RevisionsSection, {
      global: { stubs: { ChangeList: true } },
    })
    await flushPromises()
    const ids = revisions.map((r) => r.id)
    const a = must(ids[0])
    const b = must(ids[1])
    const c = must(ids[2])
    async function toggle(id: string) {
      const row = must(wrapper.findAll('tbody tr').find((tr) => tr.text().includes(id)))
      await row.find('button').trigger('click')
      await flushPromises()
    }

    await toggle(b)
    expect(body(wrapper)).toEqual([a, b, 'changes', c])
    await toggle(a)
    expect(body(wrapper)).toEqual([a, 'changes', b, c])
    await toggle(c)
    expect(body(wrapper)).toEqual([a, b, c, 'changes'])
    await toggle(b)
    expect(body(wrapper)).toEqual([a, b, 'changes', c])
    await toggle(b)
    expect(body(wrapper)).toEqual([a, b, c])
  })
})

describe('RevisionsSection attribution', () => {
  const alice = { name: 'alice', kind: 'account', role: 'admin', address: '192.0.2.10' }
  const bob = { name: 'bob', kind: 'account', role: 'operator', address: '192.0.2.11' }
  const revisions = [
    {
      id: '20261009T100000.000000000Z',
      time: '2026-10-09T10:00:00Z',
      size: 8000,
      applied: { time: '2026-10-09T09:00:00Z', by: bob, confirmedBy: alice, sum: 'a' },
    },
    {
      id: '20261009T090000.000000000Z',
      time: '2026-10-09T09:00:00Z',
      size: 7900,
      applied: { time: '2026-10-09T08:00:00Z', by: {}, outside: true, sum: 'b' },
    },
    { id: '20261009T080000.000000000Z', time: '2026-10-09T08:00:00Z', size: 7800 },
  ]

  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.mocked(api.config.revisions).mockResolvedValue(revisions)
    vi.mocked(api.config.applied).mockResolvedValue({
      time: '2026-10-09T11:00:00Z',
      by: { name: 'deploy', kind: 'token', role: 'admin', address: '192.0.2.20' },
      sum: 'c',
    })
  })

  async function as(role: string) {
    useAuthStore().user = sessionOf({ username: 'someone', role })
    useConfigStore().replaceDraft(draft({}))
    const wrapper = mount(RevisionsSection, { global: { stubs: { ChangeList: true } } })
    await flushPromises()
    return wrapper
  }

  const appliedCells = (wrapper: VueWrapper) =>
    wrapper.findAll('td[data-label="Applied by"]').map((td) => td.text())

  it('shows an admin who applied each revision and the configuration in force', async () => {
    const wrapper = await as('admin')
    expect(wrapper.findAll('th').map((th) => th.text())).toContain('Applied by')
    const [first, outside, none] = appliedCells(wrapper)
    expect(first).toContain('bob')
    expect(first).toContain('192.0.2.11')
    expect(first).toContain('confirmed by alice')
    expect(outside).toContain('Changed outside Ostiole')
    expect(none).toContain('not recorded')
    expect(api.config.applied).toHaveBeenCalledTimes(1)
    expect(wrapper.text()).toContain('applied by deploy (token) from 192.0.2.20.')
  })

  it('reads the configuration in force again on Refresh', async () => {
    const wrapper = await as('admin')
    await wrapper.vm.refresh()
    await flushPromises()
    expect(api.config.applied).toHaveBeenCalledTimes(2)
  })

  it('says when the configuration in force was changed outside Ostiole', async () => {
    vi.mocked(api.config.applied).mockResolvedValue(
      fixture<Applied>({ time: '2026-10-09T11:00:00Z', by: {}, outside: true }),
    )
    const wrapper = await as('admin')
    expect(wrapper.text()).toContain('Changed outside Ostiole on')
    expect(wrapper.text()).not.toContain('In force since')
  })

  it('says when the configuration was written by init and not yet applied', async () => {
    vi.mocked(api.config.applied).mockResolvedValue(
      fixture<Applied>({ time: '2026-10-09T11:00:00Z', by: {}, unapplied: true }),
    )
    const wrapper = await as('admin')
    expect(wrapper.text()).toContain('Written by init on')
    expect(wrapper.text()).toContain('not yet applied.')
    expect(wrapper.text()).not.toContain('In force since')
  })

  it('shows no in-force line when nothing recorded it', async () => {
    vi.mocked(api.config.applied).mockResolvedValue(null)
    const wrapper = await as('admin')
    expect(wrapper.text()).not.toContain('In force since')
  })

  it('keeps the table when the record cannot be read', async () => {
    vi.mocked(api.config.applied).mockRejectedValue(new Error('no record'))
    const wrapper = await as('admin')
    expect(appliedCells(wrapper)).toHaveLength(3)
    expect(wrapper.text()).toContain('no record')
  })

  it('spans the compare row across the extra column', async () => {
    vi.mocked(api.config.diff).mockResolvedValue([])
    const wrapper = await as('admin')
    await wrapper.find('tbody tr button').trigger('click')
    await flushPromises()
    expect(wrapper.find('td[colspan]').attributes('colspan')).toBe('5')
  })

  it.each(['operator', 'viewer'])('shows a %s neither', async (role) => {
    const wrapper = await as(role)
    expect(wrapper.findAll('th').map((th) => th.text())).not.toContain('Applied by')
    expect(appliedCells(wrapper)).toHaveLength(0)
    expect(wrapper.text()).not.toContain('In force since')
    expect(wrapper.text()).not.toContain('not recorded')
    expect(api.config.applied).not.toHaveBeenCalled()
  })
})
