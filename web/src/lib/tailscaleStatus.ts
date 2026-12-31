import { computed, ref } from 'vue'

import { api } from '@/lib/api'
import { useAsync } from '@/lib/async'
import type { TailscaleStatus } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'

/** How often the node is asked what it is doing while the page is shown. */
const POLL_MS = 5000

/** One read of the node's state, shared by the page header and the card. */
const status = ref<TailscaleStatus | null>(null)
/** The daemon's login link, kept while the login is in the air. */
const authUrl = ref('')

/**
 * The word for the badge, for each stage the node can be in. The stages
 * follow the applied configuration, so the badge says what the router is
 * doing: a node only in the draft is still off.
 */
const STATE = {
  running: 'connected',
  'cut-off': 'not connected',
  removed: 'removed',
  'needs-login': 'disconnected',
  'needs-approval': 'waiting for approval',
  starting: 'starting',
  stopped: 'stopped',
  unjoined: 'off',
  unapplied: 'off',
  // Not installed: the notice under the header says so, and a badge that
  // said 'stopped' would be a different claim.
  missing: '',
  loading: '',
}

/** What the draft says before an apply that turns Tailscale off, once it has run. */
export const TURN_OFF_NOTICE =
  'Applying this logs the router out and deletes its node key once the apply is confirmed, then removes Tailscale and its repository. Turning it on again needs a new login, and the router shows as a new machine. The old one stays in the admin console until it is removed there.'

/** Said beside a turn-off made over the tailnet itself. */
export const VIA_TAILNET_NOTICE =
  'You are connected through Tailscale. This apply cannot be confirmed from here. Use another address.'

/**
 * What Tailscale is doing, in the order a router goes through it: the
 * daemon, the apply, the login. One caller polls and the rest read what it
 * left behind.
 * @param opts poll: own the read
 */
export function useTailscaleStatus({ poll = false } = {}) {
  const config = useConfigStore()

  const read = useAsync(
    async () => {
      status.value = await api.tailscale.status()
      // The daemon's own link replaces ours as soon as it has one, and goes
      // away when the login is through.
      if (status.value.authUrl) authUrl.value = status.value.authUrl
      else if (status.value.state === 'Running') authUrl.value = ''
    },
    poll ? { interval: POLL_MS, immediate: true } : {},
  )

  /** Tailscale is on when its interface exists and is enabled, in the draft and in the saved configuration alike. */
  const inDraft = computed(() => config.tailscale?.enabled === true)
  const inSaved = computed(() =>
    (config.saved?.interfaces ?? []).some((i) => i.tailscale && i.enabled),
  )

  const stage = computed(() => {
    if (!status.value) return 'loading'
    if (!status.value.setUp) return 'missing'
    if (!inSaved.value) return inDraft.value ? 'unapplied' : 'unjoined'
    if (!status.value.running || status.value.state === 'Stopped') return 'stopped'
    if (status.value.state === 'NeedsLogin') return 'needs-login'
    if (status.value.state === 'NeedsMachineAuth') return 'needs-approval'
    if (status.value.link === 'removed') return 'removed'
    if (status.value.link === 'cut-off') return 'cut-off'
    if (status.value.state === 'Running') return 'running'
    return 'starting'
  })

  const state = computed(() => STATE[stage.value] ?? '')

  return { status, authUrl, stage, state, read, inDraft }
}
