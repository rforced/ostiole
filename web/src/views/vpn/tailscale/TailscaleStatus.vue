<script setup lang="ts">
import { LoaderCircle } from '@lucide/vue'
import { computed, ref } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import AppNotice from '@/components/AppNotice.vue'
import ConfirmButton from '@/components/ConfirmButton.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import SectionCard from '@/components/SectionCard.vue'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/async'
import { formatWhen } from '@/lib/format'
import { TURN_OFF_NOTICE, VIA_TAILNET_NOTICE, useTailscaleStatus } from '@/lib/tailscaleStatus'
import { adminOnly, useAuthStore } from '@/stores/auth'

const auth = useAuthStore()

/** The notices and the facts under Tailscale's page header. It owns the read. */
const { status, authUrl, stage, read, inDraft } = useTailscaleStatus({ poll: true })
const authKey = ref('')

/** The name as people write it, without the dot the daemon appends. */
const name = computed(() =>
  (status.value?.dnsName || status.value?.hostName || '').replace(/\.$/, ''),
)

/** Within a fortnight of expiry is worth saying; before that it is noise. */
const expiring = computed(() => {
  const at = status.value?.keyExpiry
  if (!at) return ''
  const days = (new Date(at).getTime() - Date.now()) / 86400000
  return days > 14 ? '' : formatWhen(at)
})

const login = useAsync(async (key?: string) => {
  const out = await api.tailscale.login(key)
  authUrl.value = out.authUrl ?? ''
  authKey.value = ''
  await read.run()
})

const relogin = useAsync(async (key?: string) => {
  const out = await api.tailscale.relogin(key)
  authUrl.value = out.authUrl ?? ''
  authKey.value = ''
  await read.run()
})

/** Which way the login in flight went: 'link', 'key' or ''. */
const via = ref('')

async function logIn(key?: string) {
  via.value = key ? 'key' : 'link'
  await login.run(key)
  via.value = ''
}

async function logInAgain(key?: string) {
  via.value = key ? 'key' : 'link'
  await relogin.run(key)
  via.value = ''
}

/** Why the login form is off to an operator. */
const LOGIN_DENIED = adminOnly('log', 'the router in')
const RELOGIN_DENIED = adminOnly('log', 'the router in again')

const cutOffNotice = computed(() => {
  const when = status.value?.linkSince ? ` since ${formatWhen(status.value.linkSince)}` : ''
  return `Not connected to Tailscale's servers${when}. Devices already connected may keep working. This can be an outage at Tailscale or on the way to it.`
})

const showFacts = computed(
  () =>
    stage.value === 'running' ||
    ((stage.value === 'cut-off' || stage.value === 'removed') && status.value?.state === 'Running'),
)

const logout = useAsync(async () => {
  status.value = await api.tailscale.logout()
  authUrl.value = ''
})

const retry = useAsync(async () => {
  status.value = await api.tailscale.retryPackage()
})

const INSTALL_FROM_TAILSCALE =
  "Applying this installs Tailscale from Tailscale's package repository (pkgs.tailscale.com). While Tailscale is on, every update check asks that repository as well, which shows it this router's address and distribution."
const INSTALL_FROM_DISTRIBUTION = "Applying this installs Tailscale from Arch's repositories."
const EXISTING_PACKAGE =
  "This router runs the package it had before. Turn Tailscale off and on to move to Tailscale's repository. That logs the router out."
const KEY_NOT_REPLACED = "Tailscale's repository key could not be replaced."

/** What the page says about the package, in the shape of one notice. */
interface PackageNotice {
  kind: 'info' | 'warn' | 'bad'
  title?: string
  text: string
  /** The lines under the text: what the last job said, and when it is tried again. */
  details?: string[]
  busy?: boolean
  /** The button that asks for the job again, and what it is called to an operator. */
  retry?: { label: string; denied: string }
}

const pkg = computed(() => status.value?.package ?? null)
/** The package is being taken off, so the router cannot be logged in. */
const leaving = computed(
  () => pkg.value?.state === 'removing' || pkg.value?.state === 'remove-failed',
)

/** An apply that turns Tailscale off and logs the router out, still in the draft. */
const turnsOff = computed(() => Boolean(pkg.value?.applied) && !inDraft.value)

function nextTry(): string[] {
  const at = pkg.value?.nextTry
  return at ? [`Next try at ${formatWhen(at)}.`] : []
}

function failed(title: string, again: string): PackageNotice {
  return {
    kind: 'bad',
    title,
    text: pkg.value?.error ?? '',
    details: nextTry(),
    retry: { label: 'Try again', denied: adminOnly('try', again) },
  }
}

const notice = computed<PackageNotice | null>(() => {
  const p = pkg.value
  if (!p || !status.value) return null
  switch (p.state) {
    case 'absent':
      if (!inDraft.value) return null
      return {
        kind: 'info',
        text: p.origin === 'distribution' ? INSTALL_FROM_DISTRIBUTION : INSTALL_FROM_TAILSCALE,
      }
    case 'waiting-confirm-on':
      return { kind: 'info', text: 'Tailscale is installed once the apply is confirmed.' }
    case 'waiting-confirm-off':
      return {
        kind: 'info',
        text: 'Tailscale is logged out and removed once the apply is confirmed.',
      }
    case 'waiting-apply':
      return { kind: 'info', text: 'Waiting for the pending apply to be confirmed or reverted.' }
    case 'waiting-updates':
      return { kind: 'info', text: 'Waiting for the package manager.' }
    case 'blocked':
      return {
        kind: 'warn',
        text: 'An apply was left unfinished. Apply again, or restart Ostiole, and this goes on.',
      }
    case 'installing':
      return { kind: 'info', text: 'Installing Tailscale.', busy: true }
    case 'install-failed':
      return failed('Tailscale could not be installed', 'try the install again')
    case 'removing':
      return { kind: 'info', text: 'Removing Tailscale.', busy: true }
    case 'remove-failed':
      return failed('Tailscale could not be removed', 'try the removal again')
    case 'missing':
      return {
        kind: 'warn',
        text: 'Tailscale is on in the configuration, and its package is not on this router.',
        retry: { label: 'Install', denied: adminOnly('install', 'Tailscale') },
      }
    case 'unused':
      return { kind: 'info', text: 'tailscaled is installed and not in use.' }
    case 'unavailable':
      // A daemon that is there is the page's to show, whatever can install it.
      return status.value.setUp
        ? null
        : { kind: 'info', text: 'This router cannot install Tailscale from here.' }
    case 'installed':
      // A key that could not be replaced shows on every router, whatever its package came from.
      if (!p.error) return null
      return {
        kind: 'warn',
        // The package from before the repository was Ostiole's stays until Tailscale is turned off and on.
        text: p.source === 'existing' ? EXISTING_PACKAGE : KEY_NOT_REPLACED,
        details: [p.error, ...nextTry()],
        retry: { label: 'Try again', denied: adminOnly('try', 'the key replacement again') },
      }
  }
  return null
})

/** Where the package in use came from, as a line of its own. */
const origin = computed(() => {
  const p = pkg.value
  if (p?.state !== 'installed') return ''
  if (p.source === 'tailscale') return "Installed from Tailscale's package repository."
  if (p.source === 'distribution') return "Installed from the distribution's repositories."
  return p.error ? '' : EXISTING_PACKAGE
})

/** What the last removal said about the tailnet, while the package is not on the router. */
const removalWord = computed(() => {
  const word = pkg.value?.logout ?? ''
  if (status.value?.setUp) return ''
  const listed = 'Remove it in the admin console if it is still listed.'
  if (word.startsWith('failed')) return `The tailnet could not be told. ${listed}`
  if (word === 'not attempted')
    return `This router's node key was deleted without telling the tailnet. ${listed}`
  if (word === 'skipped')
    return `This router was not signed in when Tailscale was removed. ${listed}`
  return ''
})
</script>

<template>
  <div v-if="status" class="space-y-3">
    <AppNotice v-if="turnsOff">
      <p>{{ TURN_OFF_NOTICE }}</p>
      <p v-if="status.viaTailnet">{{ VIA_TAILNET_NOTICE }}</p>
    </AppNotice>
    <AppNotice v-if="notice" :kind="notice.kind" :title="notice.title">
      <p v-if="notice.text" class="flex items-center gap-1.5">
        <LoaderCircle v-if="notice.busy" class="size-4 animate-spin" aria-hidden="true" />
        {{ notice.text }}
      </p>
      <p v-for="line in notice.details" :key="line">{{ line }}</p>
      <template v-if="notice.retry && !auth.readOnly">
        <ActionButton
          class="mt-1"
          :label="notice.retry.label"
          :busy-label="`${notice.retry.label}…`"
          :busy="retry.busy.value"
          :disabled="!auth.isAdmin"
          :title="auth.isAdmin ? undefined : notice.retry.denied"
          @click="retry.run()"
        />
        <ErrorLine v-if="retry.error.value">{{ retry.error.value }}</ErrorLine>
      </template>
    </AppNotice>
    <AppNotice v-if="removalWord">{{ removalWord }}</AppNotice>

    <template v-if="stage === 'missing'">
      <p v-if="!notice && !removalWord" class="text-sm text-ink-muted">Not joined.</p>
    </template>
    <p v-else-if="stage === 'unjoined'" class="text-sm text-ink-muted">Not joined.</p>
    <p v-else-if="stage === 'unapplied'" class="text-sm text-ink-muted">
      Apply the draft to start it.
    </p>

    <SectionCard v-else title="Node">
      <template v-if="stage === 'running'" #actions>
        <ConfirmButton
          label="Log out"
          :disabled="!auth.isAdmin"
          :title="auth.isAdmin ? undefined : adminOnly('log', 'the router out')"
          question="Log this router out of its tailnet?"
          description="The node stays in the admin console, so logging in again puts it back."
          @confirm="logout.run()"
        />
      </template>

      <div class="space-y-3">
        <AppNotice v-if="stage === 'cut-off'" kind="warn">{{ cutOffNotice }}</AppNotice>
        <AppNotice v-else-if="stage === 'removed'" kind="warn">
          This router was removed from the tailnet. Log in again to put it back; it joins as a new
          machine.
        </AppNotice>

        <template v-if="showFacts">
          <dl class="kv">
            <dt>Name</dt>
            <dd class="font-mono">{{ name }}</dd>
            <template v-if="status.ips?.length">
              <dt>Addresses</dt>
              <dd class="font-mono">{{ (status.ips ?? []).join(', ') }}</dd>
            </template>
            <template v-if="status.tailnet">
              <dt>Tailnet</dt>
              <dd>{{ status.tailnet }}</dd>
            </template>
            <template v-if="status.exitNode">
              <dt>Exit node</dt>
              <dd>
                <span class="font-mono">{{ status.exitNode }}</span> ·
                <RouterLink to="/routing" class="link">Gateways</RouterLink>
              </dd>
            </template>
            <template v-if="expiring">
              <dt>Key</dt>
              <dd>expires {{ expiring }}</dd>
            </template>
          </dl>
          <AppNotice v-for="h in status.health" :key="h">{{ h }}</AppNotice>
        </template>

        <template v-if="stage === 'removed' && !auth.readOnly && !leaving">
          <p class="text-ink-muted">
            The router joins as a new machine. Its address can change, and routes and exit node use
            need approving again in the admin console.
          </p>
          <form class="flex flex-wrap items-center gap-3" @submit.prevent="logInAgain(authKey)">
            <ActionButton
              kind="primary"
              label="Log in again"
              busy-label="Logging in…"
              :busy="via === 'link'"
              :disabled="!auth.isAdmin || relogin.busy.value"
              :title="auth.isAdmin ? undefined : RELOGIN_DENIED"
              @click="logInAgain('')"
            />
            <label for="ts-auth-key" class="text-ink-muted">or with an auth key</label>
            <input
              id="ts-auth-key"
              v-model="authKey"
              type="password"
              class="input w-48 font-mono max-sm:w-full"
              autocomplete="off"
              spellcheck="false"
              :disabled="!auth.isAdmin"
              :title="auth.isAdmin ? undefined : RELOGIN_DENIED"
            />
            <ActionButton
              type="submit"
              label="Log in with key"
              busy-label="Logging in…"
              :busy="via === 'key'"
              :disabled="!auth.isAdmin || !authKey || relogin.busy.value"
              :title="auth.isAdmin ? undefined : RELOGIN_DENIED"
            />
          </form>
          <p class="text-ink-muted">A key is used once and not kept.</p>
          <ErrorLine v-if="relogin.error.value">{{ relogin.error.value }}</ErrorLine>
        </template>

        <p v-else-if="stage === 'needs-approval'" class="text-ink-muted">
          Approve this router in the admin console.
        </p>
        <p v-else-if="stage === 'starting'" class="text-ink-muted">Starting.</p>
        <p v-else-if="stage === 'stopped'" class="text-ink-muted">Stopped.</p>

        <p v-else-if="stage === 'needs-login' && (auth.readOnly || leaving)" class="text-ink-muted">
          Not logged in.
        </p>
        <template v-else-if="stage === 'needs-login'">
          <form class="flex flex-wrap items-center gap-3" @submit.prevent="logIn(authKey)">
            <ActionButton
              kind="primary"
              label="Log in"
              busy-label="Logging in…"
              :busy="via === 'link'"
              :disabled="!auth.isAdmin || login.busy.value"
              :title="auth.isAdmin ? undefined : LOGIN_DENIED"
              @click="logIn('')"
            />
            <label for="ts-auth-key" class="text-ink-muted">or with an auth key</label>
            <input
              id="ts-auth-key"
              v-model="authKey"
              type="password"
              class="input w-48 font-mono max-sm:w-full"
              autocomplete="off"
              spellcheck="false"
              :disabled="!auth.isAdmin"
              :title="auth.isAdmin ? undefined : LOGIN_DENIED"
            />
            <ActionButton
              type="submit"
              label="Log in with key"
              busy-label="Logging in…"
              :busy="via === 'key'"
              :disabled="!auth.isAdmin || !authKey || login.busy.value"
              :title="auth.isAdmin ? undefined : LOGIN_DENIED"
            />
          </form>
          <p class="text-ink-muted">A key is used once and not kept.</p>
          <ErrorLine v-if="login.error.value">{{ login.error.value }}</ErrorLine>
        </template>

        <p v-if="authUrl && auth.isAdmin">
          Open
          <a :href="authUrl" target="_blank" rel="noreferrer" class="link">{{ authUrl }}</a>
          <span class="ml-1 text-ink-muted">
            <LoaderCircle class="mr-1 inline size-4 animate-spin" aria-hidden="true" />Waiting for
            the login.
          </span>
        </p>
      </div>
    </SectionCard>
    <p v-if="origin" class="text-sm text-ink-muted">{{ origin }}</p>
  </div>
</template>
