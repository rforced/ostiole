import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError, api } from '@/lib/api'
import type { ForeignUnit, HostReport, HostResult } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfirmStore } from '@/stores/confirm'
import { must, sessionOf } from '@/test/fixtures'
import HostPage from '@/views/system/HostPage.vue'

vi.mock('@/lib/api', () => ({
  ApiError: class extends Error {
    status: number
    constructor(status: number, message: string) {
      super(message)
      this.status = status
    }
  },
  api: { host: { status: vi.fn(), removeUnit: vi.fn() } },
}))

function hostReport(
  foreignUnits?: ForeignUnit[],
  over?: { root?: boolean; owned?: boolean },
): HostReport {
  return {
    root: over?.root ?? true,
    distro: 'Ubuntu 26.04',
    manager: 'apt-get',
    kernel: '6.17.0',
    units: [{ name: 'systemd-networkd.service', active: 'active', enabled: 'enabled' }],
    present: { nft: true },
    network: {
      backend: 'networkd',
      networkd: 'active',
      owned: over?.owned ?? true,
      pending: false,
      foreignUnits,
    },
    legacy: { tables: null },
    firewalled: true,
  }
}

async function open(
  foreignUnits?: ForeignUnit[],
  over?: { root?: boolean; owned?: boolean; role?: string },
) {
  useAuthStore().user = sessionOf({ username: over?.role ?? 'admin', role: over?.role ?? 'admin' })
  vi.mocked(api.host.status).mockResolvedValue(hostReport(foreignUnits, over))
  const wrapper = mount(HostPage, { global: { stubs: { HandoverNotice: true } } })
  await flushPromises()
  return wrapper
}

describe('HostPage', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('omits the foreign networkd row when none are reported', async () => {
    vi.mocked(api.host.status).mockResolvedValue(hostReport())
    const wrapper = mount(HostPage, { global: { stubs: { HandoverNotice: true } } })
    await flushPromises()
    expect(wrapper.text()).not.toContain('Other networkd files')
  })

  it('lists active and blocked foreign networkd files with their matched links', async () => {
    vi.mocked(api.host.status).mockResolvedValue(
      hostReport([
        {
          name: '05-eth1.network',
          path: '/etc/systemd/network/05-eth1.network',
          kind: 'network',
          scope: 'etc',
          severity: 'active',
          links: ['eth1'],
        },
        {
          name: '05-eth0.network',
          path: '/etc/systemd/network/05-eth0.network',
          kind: 'network',
          scope: 'etc',
          severity: 'shadowed',
        },
      ]),
    )
    const wrapper = mount(HostPage, { global: { stubs: { HandoverNotice: true } } })
    await flushPromises()

    expect(wrapper.text()).toContain('Other networkd files')
    const items = wrapper.findAll('dd ul li')
    expect(items).toHaveLength(2)
    expect(items[0]?.get('.badge').classes()).toContain('badge-warn')
    expect(items[0]?.get('.badge').text()).toBe('active')
    expect(items[0]?.text()).toContain('/etc/systemd/network/05-eth1.network')
    expect(items[0]?.text()).toContain('(eth1)')

    expect(items[1]?.get('.badge').classes()).not.toContain('badge-warn')
    expect(items[1]?.get('.badge').text()).toBe('blocked')
    expect(items[1]?.text()).toContain('/etc/systemd/network/05-eth0.network')
  })

  it('offers Remove only for root, owned, /etc files with no links, and disables it for non-admins', async () => {
    const removable: ForeignUnit = {
      name: '05-eth0.network',
      path: '/etc/systemd/network/05-eth0.network',
      kind: 'network',
      scope: 'etc',
      severity: 'shadowed',
    }
    const withLinks: ForeignUnit = {
      name: '05-eth1.network',
      path: '/etc/systemd/network/05-eth1.network',
      kind: 'network',
      scope: 'etc',
      severity: 'active',
      links: ['eth1'],
    }
    const outsideEtc: ForeignUnit = {
      name: '10-cloud.network',
      path: '/run/systemd/network/10-cloud.network',
      kind: 'network',
      scope: 'run',
      severity: 'active',
    }
    const elsewhereUnderEtc: ForeignUnit = {
      name: '20-custom.network',
      path: '/etc/other/20-custom.network',
      kind: 'network',
      scope: 'etc',
      severity: 'active',
    }

    const admin = await open([removable, withLinks, outsideEtc, elsewhereUnderEtc])
    const rows = admin.findAll('dd ul li')
    const btn = rows[0]?.find('button')
    expect(btn?.exists()).toBe(true)
    expect(btn?.text()).toBe('Remove')
    expect(btn?.attributes('disabled')).toBeUndefined()
    expect(rows[1]?.find('button').exists()).toBe(false)
    expect(rows[2]?.find('button').exists()).toBe(false)
    expect(rows[3]?.find('button').exists()).toBe(false)

    const notRoot = await open([removable], { root: false })
    expect(notRoot.find('dd ul li button').exists()).toBe(false)

    const notOwned = await open([removable], { owned: false })
    expect(notOwned.find('dd ul li button').exists()).toBe(false)

    const operator = await open([removable], { role: 'operator' })
    const opBtn = operator.find('dd ul li button')
    expect(opBtn.exists()).toBe(true)
    expect(opBtn.attributes('disabled')).toBeDefined()
    expect(opBtn.attributes('title')).toBe('Only an admin can remove it.')

    const viewer = await open([removable], { role: 'viewer' })
    expect(viewer.find('dd ul li button').exists()).toBe(false)
  })

  it('shows muted console advice for in-use /etc/systemd/network files and files outside it', async () => {
    const wrapper = await open([
      {
        name: '00-lan.network',
        path: '/etc/systemd/network/00-lan.network',
        kind: 'network',
        scope: 'etc',
        severity: 'active',
        links: ['eth0'],
        precedes: true,
      },
      {
        name: '05-eth1.network',
        path: '/etc/systemd/network/05-eth1.network',
        kind: 'network',
        scope: 'etc',
        severity: 'active',
        links: ['eth1'],
        precedes: false,
      },
      {
        name: '10-cloud.network',
        path: '/run/systemd/network/10-cloud.network',
        kind: 'network',
        scope: 'run',
        severity: 'active',
      },
      {
        name: '20-custom.network',
        path: '/etc/other/20-custom.network',
        kind: 'network',
        scope: 'etc',
        severity: 'active',
        links: ['eth2'],
      },
    ])

    const rows = wrapper.findAll('dd ul li')
    expect(rows[0]?.text()).toContain(
      'In use. Removing it can change addresses, so move it away on the console and run networkctl reload.',
    )
    expect(rows[1]?.text()).toContain(
      'In use, although Ostiole blocks it. On the console, run networkctl reload, or restart systemd-networkd if that does not help. Then remove it.',
    )
    expect(rows[2]?.text()).toContain(
      'Outside /etc/systemd/network, so it is not removed here. Mask it, or remove what writes it, on the console.',
    )
    expect(rows[3]?.text()).toContain(
      'Outside /etc/systemd/network, so it is not removed here. Mask it, or remove what writes it, on the console.',
    )
  })

  it('says only "In use." for in-use /etc/systemd/network files when Ostiole does not own networking', async () => {
    const wrapper = await open(
      [
        {
          name: '00-lan.network',
          path: '/etc/systemd/network/00-lan.network',
          kind: 'network',
          scope: 'etc',
          severity: 'active',
          links: ['eth0'],
          precedes: true,
        },
        {
          name: '05-eth1.network',
          path: '/etc/systemd/network/05-eth1.network',
          kind: 'network',
          scope: 'etc',
          severity: 'active',
          links: ['eth1'],
          precedes: false,
        },
      ],
      { owned: false },
    )

    const rows = wrapper.findAll('dd ul li')
    expect(rows[0]?.find('p').text()).toBe('In use.')
    expect(rows[1]?.find('p').text()).toBe('In use.')
  })

  it('shows the ownership note under the list only for root when not owned with /etc/systemd/network files', async () => {
    const inDir: ForeignUnit = {
      name: '05-eth0.network',
      path: '/etc/systemd/network/05-eth0.network',
      kind: 'network',
      scope: 'etc',
      severity: 'shadowed',
    }
    const outside: ForeignUnit = {
      name: '20-custom.network',
      path: '/etc/other/20-custom.network',
      kind: 'network',
      scope: 'etc',
      severity: 'active',
    }
    const line =
      'Unused files in /etc/systemd/network can be removed once Ostiole runs the network.'

    expect((await open([inDir], { owned: false })).text()).toContain(line)
    expect((await open([inDir], { owned: true })).text()).not.toContain(line)
    expect((await open([inDir], { root: false, owned: false })).text()).not.toContain(line)
    expect((await open([outside], { owned: false })).text()).not.toContain(line)
    const inUse: ForeignUnit = { ...inDir, severity: 'active', links: ['eth0'] }
    expect((await open([inUse], { owned: false })).text()).not.toContain(line)
  })

  it('uses the matching confirm description for blocked .network, other .network and .netdev files', async () => {
    const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
    const wrapper = await open([
      {
        name: '05-eth0.network',
        path: '/etc/systemd/network/05-eth0.network',
        kind: 'network',
        scope: 'etc',
        severity: 'shadowed',
      },
      {
        name: '00-early.network',
        path: '/etc/systemd/network/00-early.network',
        kind: 'network',
        scope: 'etc',
        severity: 'active',
        precedes: true,
      },
      {
        name: '10-vx0.netdev',
        path: '/etc/systemd/network/10-vx0.netdev',
        kind: 'netdev',
        scope: 'etc',
        severity: 'active',
      },
    ])

    const buttons = wrapper.findAll('dd ul li button')
    expect(buttons).toHaveLength(3)

    await must(buttons[0]).trigger('click')
    expect(ask).toHaveBeenLastCalledWith(
      expect.objectContaining({
        question: 'Remove 05-eth0.network?',
        confirmLabel: 'Remove',
        description:
          'Ostiole already blocks this file, so no address changes. A copy is kept on the router.',
      }),
    )

    await must(buttons[1]).trigger('click')
    expect(ask).toHaveBeenLastCalledWith(
      expect.objectContaining({
        question: 'Remove 00-early.network?',
        confirmLabel: 'Remove',
        description:
          "It is refused if a link uses it. After networkd's next reload or restart a matching link follows Ostiole's configuration. A copy is kept on the router.",
      }),
    )

    await must(buttons[2]).trigger('click')
    expect(ask).toHaveBeenLastCalledWith(
      expect.objectContaining({
        question: 'Remove 10-vx0.netdev?',
        confirmLabel: 'Remove',
        description:
          'It is refused while something uses its device. A device only this file makes stays until the next restart and is not made again. A copy is kept on the router.',
      }),
    )
    expect(api.host.removeUnit).not.toHaveBeenCalled()
  })

  it('disables all Remove buttons while running, shows output and shrinks the list on success', async () => {
    vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    const first: ForeignUnit = {
      name: '05-eth0.network',
      path: '/etc/systemd/network/05-eth0.network',
      kind: 'network',
      scope: 'etc',
      severity: 'shadowed',
    }
    const second: ForeignUnit = {
      name: '10-vx0.netdev',
      path: '/etc/systemd/network/10-vx0.netdev',
      kind: 'netdev',
      scope: 'etc',
      severity: 'active',
    }
    let finish!: (res: HostResult) => void
    vi.mocked(api.host.removeUnit).mockImplementation(
      () =>
        new Promise<HostResult>((resolve) => {
          finish = resolve
        }),
    )

    const wrapper = await open([first, second])
    const buttons = wrapper.findAll('dd ul li button')
    await must(buttons[0]).trigger('click')
    await flushPromises()

    expect(api.host.removeUnit).toHaveBeenCalledWith('05-eth0.network')
    for (const b of wrapper.findAll('dd ul li button')) {
      expect(b.attributes('disabled')).toBeDefined()
    }

    finish({
      output: 'Moved 05-eth0.network to /etc/ostiole/networkd-removed.',
      status: hostReport([second]),
    })
    await flushPromises()

    expect(wrapper.find('[role="status"]').text()).toContain(
      'Moved 05-eth0.network to /etc/ostiole/networkd-removed.',
    )
    const remaining = wrapper.findAll('dd ul li')
    expect(remaining).toHaveLength(1)
    expect(remaining[0]?.text()).toContain('/etc/systemd/network/10-vx0.netdev')
    expect(remaining[0]?.find('button').attributes('disabled')).toBeUndefined()
    expect(api.host.status).toHaveBeenCalledTimes(1)
  })

  it('shows a 409 refusal in ErrorLine and refreshes the report', async () => {
    vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    const unit: ForeignUnit = {
      name: '00-lan.network',
      path: '/etc/systemd/network/00-lan.network',
      kind: 'network',
      scope: 'etc',
      severity: 'active',
      precedes: true,
    }
    const wrapper = await open([unit])

    vi.mocked(api.host.removeUnit).mockRejectedValue(
      new ApiError(
        409,
        'eth0 follows 00-lan.network, so removing it can change its addresses. On the console, move the file away and run networkctl reload.',
      ),
    )
    vi.mocked(api.host.status).mockResolvedValue(hostReport([]))

    await wrapper.find('dd ul li button').trigger('click')
    await flushPromises()

    expect(wrapper.find('[role="alert"]').text()).toContain(
      'eth0 follows 00-lan.network, so removing it can change its addresses.',
    )
    expect(api.host.status).toHaveBeenCalledTimes(2)
    expect(wrapper.text()).not.toContain('Other networkd files')
  })

  it('clears a refusal or output on Refresh so a refresh error can show', async () => {
    vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    const unit: ForeignUnit = {
      name: '05-eth0.network',
      path: '/etc/systemd/network/05-eth0.network',
      kind: 'network',
      scope: 'etc',
      severity: 'shadowed',
    }
    const wrapper = await open([unit])

    vi.mocked(api.host.removeUnit).mockRejectedValueOnce(new ApiError(409, 'in use refusal'))
    vi.mocked(api.host.status).mockResolvedValueOnce(hostReport([unit]))
    await wrapper.find('dd ul li button').trigger('click')
    await flushPromises()
    expect(wrapper.find('[role="alert"]').text()).toBe('in use refusal')

    const refreshBtn = must(wrapper.findAll('button').find((b) => b.text() === 'Refresh'))
    vi.mocked(api.host.status).mockRejectedValueOnce(new Error('network down'))
    await refreshBtn.trigger('click')
    await flushPromises()
    expect(wrapper.find('[role="alert"]').text()).toBe('network down')

    vi.mocked(api.host.status).mockResolvedValueOnce(hostReport([unit]))
    await refreshBtn.trigger('click')
    await flushPromises()
    expect(wrapper.find('[role="alert"]').exists()).toBe(false)

    vi.mocked(api.host.removeUnit).mockResolvedValueOnce({
      output: 'Moved 05-eth0.network to /etc/ostiole/networkd-removed.',
      status: hostReport([]),
    })
    await wrapper.find('dd ul li button').trigger('click')
    await flushPromises()
    expect(wrapper.find('[role="status"]').text()).toContain('Moved 05-eth0.network')

    vi.mocked(api.host.status).mockResolvedValueOnce(hostReport([]))
    await refreshBtn.trigger('click')
    await flushPromises()
    expect(wrapper.find('[role="status"]').exists()).toBe(false)
  })
})
