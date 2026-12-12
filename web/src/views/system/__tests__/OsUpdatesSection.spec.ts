import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { SysupdateStatus, UpdateMode } from '@/lib/types.gen'
import { api } from '@/lib/api'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { useConfirmStore } from '@/stores/confirm'
import OsUpdatesSection from '@/views/system/OsUpdatesSection.vue'
import { configOf, must, sessionOf } from '@/test/fixtures'

vi.mock('@/lib/api', () => ({
  api: {
    systemUpdates: {
      status: vi.fn(),
      check: vi.fn(),
      apply: vi.fn(),
      reboot: vi.fn(),
    },
  },
  errorMessage: (e: unknown) => String(e),
}))

/** A Fedora router with two updates waiting, one of them a security fix. */
const waiting: SysupdateStatus = {
  manager: 'dnf',
  distro: 'Fedora Linux 44',
  available: true,
  securityCapable: true,
  mode: 'manual',
  running: false,
  ownRepos: [],
  lastCheck: '2026-09-21T12:00:00Z',
  pending: {
    security: 1,
    ownRepo: 0,
    packages: [
      { name: 'openssl', from: '3.2.1', to: '3.2.2', repo: 'updates', security: true },
      { name: 'vim', from: '9.1.1', to: '9.1.2', repo: 'updates' },
    ],
  },
}

const findInstall = (w: VueWrapper) =>
  w.findAll('button').find((b) => b.text().startsWith('Install'))
const findCheck = (w: VueWrapper) =>
  w.findAll('button').find((b) => b.text().startsWith('Check now'))
const findWaiting = (w: VueWrapper) =>
  w.findAll('section').find((s) => s.text().startsWith('Waiting'))
const installButton = (w: VueWrapper) => must(findInstall(w))
const checkButton = (w: VueWrapper) => must(findCheck(w))
const waitingCard = (w: VueWrapper) => must(findWaiting(w))
const waitingNames = (w: VueWrapper) =>
  waitingCard(w)
    .findAll('tbody span.font-mono')
    .map((n) => n.text())

/** A draft with the given update settings, as a signed-in page has one. */
function draftWith(mode: UpdateMode, exclude?: string[]) {
  useConfigStore().replaceDraft(
    configOf({
      version: 11,
      updates: { system: { mode, exclude } },
      zones: [],
      interfaces: [],
      rules: [],
    }),
  )
}

async function mountWith(status: SysupdateStatus, role = 'admin') {
  useAuthStore().user = sessionOf({ username: role, role })
  vi.mocked(api.systemUpdates.status).mockResolvedValue(status)
  const w = mount(OsUpdatesSection)
  await flushPromises()
  return w
}

describe('OsUpdatesSection', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    // Only the poll's interval: flushPromises needs a real setTimeout.
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
    vi.mocked(api.systemUpdates.status).mockReset()
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('offers what is waiting when nothing is running', async () => {
    const w = await mountWith(waiting)
    const button = installButton(w)
    // Manual mode installs everything, because pressing the button is
    // asking for it.
    expect(button.text()).toBe('Install all updates')
    expect(button.attributes('disabled')).toBeUndefined()
    expect(button.attributes('aria-busy')).toBe('false')
  })

  // Installing is an admin's; an operator can still look.
  it('keeps the install from an operator', async () => {
    draftWith('manual', [])
    const w = await mountWith(waiting, 'operator')
    expect(installButton(w).attributes('disabled')).toBeDefined()
    expect(w.text()).toContain('Only an admin can install updates')
  })

  it('follows the mode when it is security only', async () => {
    const w = await mountWith({ ...waiting, mode: 'security' })
    expect(installButton(w).text()).toBe('Install security updates')
  })

  it('says so on the button while the transaction runs', async () => {
    const w = await mountWith({ ...waiting, running: true })
    const button = installButton(w)
    // A package manager reports no progress, so the button is the whole
    // account of it.
    expect(button.text()).toBe('Installing…')
    expect(button.attributes('disabled')).toBeDefined()
    expect(button.attributes('aria-busy')).toBe('true')
    expect(button.find('.animate-spin').exists()).toBe(true)
  })

  it('says so on the button before the first poll has seen it running', async () => {
    vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    const w = await mountWith(waiting)
    // apply returns as soon as the router is claimed, and the status it
    // answers with is the first thing that says so. Without install.busy
    // covering the request itself the button would sit there looking dead.
    let claimed: (status: SysupdateStatus) => void = () => undefined
    vi.mocked(api.systemUpdates.apply).mockReturnValue(
      new Promise((resolve) => {
        claimed = resolve
      }),
    )

    await installButton(w).trigger('click')
    await flushPromises()
    expect(installButton(w).text()).toBe('Installing…')

    claimed({ ...waiting, running: true })
    await flushPromises()
    // And keeps saying it once running has taken over from install.busy.
    expect(installButton(w).text()).toBe('Installing…')
  })

  // Arch has no security channel, so an unset mode means manual there,
  // and the choice shown is the one the router runs.
  it('shows the mode an unset configuration means on this router', async () => {
    useConfigStore().replaceDraft(
      configOf({
        version: 11,
        updates: {},
        zones: [],
        interfaces: [],
        rules: [],
      }),
    )
    const arch = { ...waiting, manager: 'pacman', securityCapable: false, defaultMode: 'manual' }
    const w = await mountWith(arch)
    expect(w.find<HTMLInputElement>('#os-upd-mode-manual').element.checked).toBe(true)
    expect(w.find<HTMLInputElement>('#os-upd-mode-security').element.checked).toBe(false)
  })

  // The Waiting card is what the install button installs.
  it('lists everything on manual', async () => {
    const w = await mountWith(waiting)
    expect(waitingNames(w)).toEqual(['openssl', 'vim'])
    expect(waitingCard(w).text()).toContain('1 of them security.')
  })

  it('lists only the security fixes on security', async () => {
    const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
    const w = await mountWith({ ...waiting, mode: 'security' })
    expect(waitingNames(w)).toEqual(['openssl'])
    expect(waitingCard(w).text()).not.toContain('of them security')
    await installButton(w).trigger('click')
    expect(ask).toHaveBeenCalledWith(expect.objectContaining({ question: 'Install 1 update?' }))
  })

  it('says so when security has nothing to install', async () => {
    const vim = must(must(waiting.pending.packages)[1])
    const w = await mountWith({
      ...waiting,
      mode: 'security',
      pending: { security: 0, ownRepo: 0, packages: [vim] },
    })
    expect(findWaiting(w)).toBeUndefined()
    expect(w.text()).toContain('No security updates are waiting.')
    expect(installButton(w).attributes('disabled')).toBeDefined()
  })

  // Nothing refreshes what the last check and install found on disabled,
  // so none of it shows and nothing can be checked or installed.
  it('shows only when it last checked on disabled', async () => {
    const w = await mountWith({
      ...waiting,
      mode: 'disabled',
      rebootRequired: true,
      rebootReason: 'kernel 6.12.1 is installed but 6.12.0 is running',
      lastRun: '2026-09-20T04:30:00Z',
      lastError: 'dnf upgrade failed',
      checkError: 'no route to the mirror',
    })
    expect(w.text()).toContain('Last checked')
    expect(findWaiting(w)).toBeUndefined()
    expect(findCheck(w)).toBeUndefined()
    expect(findInstall(w)).toBeUndefined()
    for (const gone of ['wants a reboot', 'Last run', 'dnf upgrade failed', 'last check failed']) {
      expect(w.text()).not.toContain(gone)
    }
  })

  // The page follows the mode as it is chosen, before it is applied.
  it('follows the mode in the draft', async () => {
    draftWith('manual')
    const w = await mountWith(waiting)
    expect(waitingNames(w)).toEqual(['openssl', 'vim'])

    await w.get('#os-upd-mode-security').setValue(true)
    expect(waitingNames(w)).toEqual(['openssl'])
    expect(installButton(w).text()).toBe('Install security updates')

    await w.get('#os-upd-mode-disabled').setValue(true)
    expect(findWaiting(w)).toBeUndefined()
    expect(findCheck(w)).toBeUndefined()
    expect(w.text()).toContain('Nothing is checked or installed, on a schedule or by hand.')

    await w.get('#os-upd-mode-all').setValue(true)
    expect(waitingNames(w)).toEqual(['openssl', 'vim'])
    expect(checkButton(w).exists()).toBe(true)
  })

  // Only a check that answered can say nothing is waiting.
  it('calls nothing up to date before a check has answered', async () => {
    const empty = { security: 0, ownRepo: 0, packages: null }
    let w = await mountWith({ ...waiting, lastCheck: undefined, pending: empty })
    expect(w.text()).not.toContain('up to date')
    w = await mountWith({ ...waiting, checkError: 'no route to the mirror', pending: empty })
    expect(w.text()).not.toContain('up to date')
    w = await mountWith({ ...waiting, pending: empty })
    expect(w.text()).toContain('Everything is up to date.')
  })

  // A package on Never upgrade stays listed, and Install leaves it alone.
  it('marks what is never upgraded and installs the rest', async () => {
    draftWith('manual', ['vim*'])
    const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    vi.mocked(api.systemUpdates.apply).mockResolvedValue(waiting)
    const w = await mountWith(waiting)
    const badges = waitingCard(w)
      .findAll('tbody tr')
      .map((r) => r.findAll('.badge').map((b) => b.text()))
    expect(badges).toEqual([['security'], ['never upgrade']])

    await installButton(w).trigger('click')
    await flushPromises()
    expect(ask).toHaveBeenCalledWith(expect.objectContaining({ question: 'Install 1 update?' }))
    // As the page shows it, whether or not it is applied yet.
    expect(api.systemUpdates.apply).toHaveBeenLastCalledWith(false, ['vim*'])

    useConfigStore().setUpdates('system', { exclude: ['openssl', 'vim'] })
    await flushPromises()
    expect(installButton(w).attributes('disabled')).toBeDefined()
  })

  // dnf takes an arch or a version in an entry, so the page reads them as dnf does.
  it('marks a package the list names with its arch or version', async () => {
    draftWith('manual', ['openssl.x86_64', 'vim-9.1*'])
    const w = await mountWith({
      ...waiting,
      pending: {
        security: 1,
        ownRepo: 0,
        packages: waiting.pending.packages?.map((p) => ({ ...p, arch: 'x86_64' })) ?? null,
      },
    })
    const badges = waitingCard(w)
      .findAll('tbody tr')
      .map((r) => r.findAll('.badge').map((b) => b.text()))
    expect(badges).toEqual([['security', 'never upgrade'], ['never upgrade']])
    expect(installButton(w).attributes('disabled')).toBeDefined()
  })

  it('does nothing when the confirmation is refused', async () => {
    vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
    const w = await mountWith(waiting)
    await installButton(w).trigger('click')
    await flushPromises()
    expect(api.systemUpdates.apply).not.toHaveBeenCalled()
    expect(installButton(w).text()).toBe('Install all updates')
  })

  describe('with a repository Ostiole added', () => {
    /** The same router with Tailscale's package waiting beside the other two. */
    const tailscale = { name: 'tailscale', from: '1.96.0', to: '1.96.2', repo: 'ostiole-tailscale' }
    const withOwn: SysupdateStatus = {
      ...waiting,
      mode: 'security',
      ownRepos: ['Tailscale'],
      pending: {
        security: 1,
        ownRepo: 1,
        packages: [...(waiting.pending.packages ?? []), { ...tailscale, ownRepo: true }],
      },
    }

    it('installs its updates with the security fixes and marks them', async () => {
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
      const w = await mountWith(withOwn)
      expect(waitingNames(w)).toEqual(['openssl', 'tailscale'])
      const badges = waitingCard(w)
        .findAll('tbody tr')
        .map((r) => r.findAll('.badge').map((b) => b.text()))
      expect(badges).toEqual([['security'], ['added repository']])
      await installButton(w).trigger('click')
      expect(ask).toHaveBeenCalledWith(expect.objectContaining({ question: 'Install 2 updates?' }))
    })

    it('lists everything outside security mode, the repository mark kept', async () => {
      const w = await mountWith({ ...withOwn, mode: 'manual' })
      expect(waitingNames(w)).toEqual(['openssl', 'vim', 'tailscale'])
      expect(waitingCard(w).text()).toContain('added repository')
    })

    it('says which repositories the security mode covers, under the modes', async () => {
      draftWith('security')
      const w = await mountWith({ ...withOwn, ownRepos: ['Tailscale', 'ELRepo'] })
      expect(w.text()).toContain(
        'Updates from repositories Ostiole added (Tailscale, ELRepo) are installed with the security fixes. Those repositories publish no security advisories.',
      )
    })

    it('leaves the line out when no repository is covered', async () => {
      draftWith('security')
      const w = await mountWith(waiting)
      expect(w.text()).not.toContain('repositories Ostiole added')
    })
  })

  // A note is about the whole check, so it is not a caption on the list.
  describe('a note on the check', () => {
    const note =
      "Tailscale's repository could not be read at the last check, so its updates are not listed."
    const noted = (over: Partial<SysupdateStatus> = {}, packages = waiting.pending.packages) =>
      ({
        ...waiting,
        ...over,
        pending: { security: 1, ownRepo: 0, packages, note },
      }) as SysupdateStatus

    it('shows in the main card, not the Waiting card', async () => {
      const w = await mountWith(noted())
      expect(waitingCard(w).text()).not.toContain('could not be read')
      const notice = w.get('[role="note"]')
      expect(notice.text()).toBe(note)
      expect(w.find('section').text()).toContain(note)
    })

    it('shows with nothing waiting, and then nothing is called up to date', async () => {
      const w = await mountWith(noted({}, null))
      expect(findWaiting(w)).toBeUndefined()
      expect(w.text()).toContain(note)
      expect(w.text()).not.toContain('up to date')
    })

    it('still says no security fix is waiting when others are', async () => {
      const vim = must(must(waiting.pending.packages)[1])
      const w = await mountWith(noted({ mode: 'security' }, [vim]))
      expect(findWaiting(w)).toBeUndefined()
      expect(w.text()).toContain('No security updates are waiting.')
      expect(w.text()).toContain(note)
    })

    it('is not there without one', async () => {
      const w = await mountWith(waiting)
      expect(w.find('[role="note"]').exists()).toBe(false)
    })
  })
})
