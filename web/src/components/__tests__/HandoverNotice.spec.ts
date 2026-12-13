import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'

import HandoverNotice from '@/components/HandoverNotice.vue'
import type { HostReport, NetworkState } from '@/lib/types.gen'
import { fixture } from '@/test/fixtures'

/** A root daemon whose host still has NetworkManager holding the addresses. */
function report(network: Partial<NetworkState> = {}, root = true) {
  return fixture<HostReport>({
    root,
    network: {
      backend: 'networkd',
      networkd: 'inactive',
      owned: false,
      managers: ['NetworkManager'],
      pending: false,
      ...network,
    },
  })
}

const shown = (r: HostReport | null) =>
  mount(HandoverNotice, { props: { report: r } }).find('[role="note"]')

describe('HandoverNotice', () => {
  it('says the addresses are still with the old manager, and how to take them', () => {
    const text = shown(report()).text()
    expect(text).toContain('Addressing is still with NetworkManager')
    expect(text).toContain('interface settings will not take effect')
    expect(text).toContain('ostiole takeover --network, then')
    expect(text).toContain('ostiole takeover --network --confirm from a second session')
    expect(text).toContain('within three minutes')
  })

  // Nothing to name, and no networkd to take the units Ostiole writes either.
  it('says so when no manager is listed and networkd is not running', () => {
    const text = shown(report({ managers: [] })).text()
    expect(text).toContain("Ostiole does not have this router's addresses")
    expect(text).toContain('the network service is not running')
    expect(text).toContain('interface settings will not take effect')
    expect(text).toContain('ostiole takeover --network, then')
    expect(text).toContain('within three minutes')
    expect(text).not.toContain('Addressing is still with')
  })

  it('names every manager that is still running', () => {
    const text = shown(report({ managers: ['NetworkManager', 'wicked'] })).text()
    expect(text).toContain('Addressing is still with NetworkManager, wicked')
  })

  it('points a waiting handover at the confirm command', () => {
    const text = shown(report({ pending: true, networkd: 'active', managers: [] })).text()
    expect(text).toContain('A handover is waiting.')
    expect(text).toContain('ostiole takeover --network --confirm')
    expect(text).toContain('previous manager comes back on its own')
  })

  // The old manager is listed while a handover waits, so both rows hold.
  it('says only the waiting handover while one is armed', () => {
    const text = shown(report({ pending: true, networkd: 'active' })).text()
    expect(text).toContain('A handover is waiting.')
    expect(text).not.toContain('Addressing is still with')
  })

  // With the network service stopped there is nothing to confirm: the timer's
  // revert is what puts the old manager back.
  it.each([
    ['inactive', ['NetworkManager']],
    ['inactive', []],
    ['missing', []],
  ])(
    'does not ask for a confirm when the network service is %s and a revert is armed',
    (networkd, managers) => {
      const text = shown(report({ pending: true, networkd, managers })).text()
      expect(text).toContain('The network service is stopped while a revert timer is armed.')
      expect(text).toContain('the revert puts the previous network manager back')
      expect(text).not.toContain('--confirm')
      expect(text).not.toContain('A handover is waiting.')
      expect(text).not.toContain('Addressing is still with')
      expect(text).not.toContain('systemd-networkd')
    },
  )

  // The revert stops the timer first, so a running one is never also pending.
  it('says the revert is under way, not that the old manager still has the addresses', () => {
    const text = shown(report({ reverting: true })).text()
    expect(text).toContain('A revert is under way')
    expect(text).toContain('returned to NetworkManager')
    expect(text).not.toContain('Addressing is still with')
    expect(text).not.toContain('--confirm')
  })

  it('names the previous manager when the record does not', () => {
    const text = shown(report({ reverting: true, managers: [] })).text()
    expect(text).toContain('returned to the previous network manager')
  })

  // The switch is still moving the addresses: a confirm has to wait for it,
  // and it is not the old manager's, a revert's, or nobody's. A switch run
  // with a confirm window of 0 arms no timer, so no confirm is promised.
  it('says the handover is under way while the switch runs', () => {
    const text = shown(report({ switching: true, networkd: 'active' })).text()
    expect(text).toContain('A handover is under way')
    expect(text).toContain(
      'Once it ends, this page says whether a handover is waiting to be confirmed',
    )
    expect(text).not.toContain('--confirm')
    expect(text).not.toContain('Addressing is still with')
    expect(text).not.toContain('A handover is waiting.')
  })

  it.each([
    ['Ostiole has the addresses', report({ owned: true })],
    ['the daemon is not root', report({}, false)],
    ['the daemon runs with no network backend', report({ backend: 'none' })],
    ['no manager is listed and networkd is running', report({ managers: [], networkd: 'active' })],
    ['the report has not arrived', null],
  ])('says nothing when %s', (_, r) => {
    expect(shown(r).exists()).toBe(false)
  })

  it('starts nothing: it has no button', () => {
    const w = mount(HandoverNotice, { props: { report: report() } })
    expect(w.find('button').exists()).toBe(false)
  })
})
