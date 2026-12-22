<script setup lang="ts">
import { computed, ref } from 'vue'

import AppNotice from '@/components/AppNotice.vue'
import ConfirmButton from '@/components/ConfirmButton.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import HandoverNotice from '@/components/HandoverNotice.vue'
import RefreshButton from '@/components/RefreshButton.vue'
import SectionCard from '@/components/SectionCard.vue'
import { api } from '@/lib/api'
import { errorMessage, useAsync } from '@/lib/async'
import type { ForeignUnit, HostReport, UnitState } from '@/lib/types.gen'
import { adminOnly, useAuthStore } from '@/stores/auth'

/**
 * The router Ostiole runs on, as facts: the distribution, the units, the
 * daemons it drives, who owns the addresses. Packages and units are
 * `ostiole repair` on the console.
 */

const NETWORKD_ETC_DIR = '/etc/systemd/network'

const auth = useAuthStore()
const report = ref<HostReport | null>(null)
const removing = ref('')
const removeError = ref('')
const removeOutput = ref('')

const refresh = useAsync(
  async () => {
    report.value = await api.host.status()
  },
  { immediate: true },
)

function reload() {
  removeError.value = ''
  removeOutput.value = ''
  return refresh.run()
}

const root = computed(() => report.value?.root === true)
const units = computed(() => report.value?.units ?? [])
const network = computed(() => report.value?.network)
const foreignUnits = computed(() => network.value?.foreignUnits ?? [])
const waitForOwnership = computed(
  () =>
    root.value &&
    network.value?.owned !== true &&
    foreignUnits.value.some((u) => inEtcNetworkd(u) && !u.links?.length),
)
// A handover networkd holds until it is confirmed is not Ostiole's yet, and the
// managers listed are the ones it replaced. Once the revert runs they are the
// ones coming back. A revert timer armed while networkd is stopped has nothing
// to confirm: pending with networkd active is NetworkState.Waiting in
// internal/host, the one test a prompt to confirm rests on.
const owner = computed(() => {
  const n = network.value
  if (n?.owned) return 'owned by Ostiole'
  if (n?.switching) return 'being handed to the network service'
  if (n?.pending && n.networkd === 'active')
    return 'owned by the network service, waiting to be confirmed'
  if (n?.pending) return 'the network service is stopped, with a revert timer armed'
  if (n?.reverting)
    return 'being returned to ' + (n.managers?.join(', ') || 'the previous network manager')
  return 'owned by ' + (n?.managers?.join(', ') || 'something Ostiole does not drive')
})
const present = computed(() => {
  const p = report.value?.present ?? {}
  return Object.keys(p)
    .filter((name) => p[name])
    .join(' ')
})
const missing = computed(() => {
  const p = report.value?.present ?? {}
  return Object.keys(p)
    .filter((name) => !p[name])
    .join(' ')
})

function unitClass(u: UnitState) {
  return u.active === 'active' || u.enabled === 'enabled' ? 'badge badge-ok' : 'badge badge-warn'
}

function inEtcNetworkd(u: ForeignUnit) {
  return u.name !== '' && !u.name.includes('/') && u.path === `${NETWORKD_ETC_DIR}/${u.name}`
}

function canRemove(u: ForeignUnit) {
  return root.value && network.value?.owned === true && inEtcNetworkd(u) && !u.links?.length
}

function unitNote(u: ForeignUnit) {
  if (!inEtcNetworkd(u)) {
    return 'Outside /etc/systemd/network, so it is not removed here. Mask it, or remove what writes it, on the console.'
  }
  if (u.links?.length) {
    if (network.value?.owned !== true) return 'In use.'
    return u.precedes
      ? 'In use. Removing it can change addresses, so move it away on the console and run networkctl reload.'
      : 'In use, although Ostiole blocks it. On the console, run networkctl reload, or restart systemd-networkd if that does not help. Then remove it.'
  }
  return ''
}

function removeDescription(u: ForeignUnit) {
  if (u.kind === 'netdev') {
    return 'It is refused while something uses its device. A device only this file makes stays until the next restart and is not made again. A copy is kept on the router.'
  }
  if (u.severity === 'shadowed') {
    return 'Ostiole already blocks this file, so no address changes. A copy is kept on the router.'
  }
  return "It is refused if a link uses it. After networkd's next reload or restart a matching link follows Ostiole's configuration. A copy is kept on the router."
}

async function removeUnit(name: string) {
  if (removing.value) return
  removing.value = name
  removeError.value = ''
  removeOutput.value = ''
  try {
    const result = await api.host.removeUnit(name)
    removeOutput.value = result.output ?? ''
    if (result.status) report.value = result.status
  } catch (e) {
    removeError.value = errorMessage(e)
    await refresh.run()
  } finally {
    removing.value = ''
  }
}
</script>

<template>
  <SectionCard title="This Router">
    <template #intro>
      What Ostiole found underneath itself. To put the packages and units back, run
      <code class="font-mono text-code">ostiole repair</code> on the console.
    </template>
    <template #actions>
      <RefreshButton
        :busy="refresh.busy.value"
        :updated-at="refresh.updatedAt.value"
        @click="reload"
      />
    </template>
    <div class="space-y-4">
      <p v-if="!report" class="text-ink-muted">Reading…</p>
      <dl v-else class="kv">
        <dt>Distribution</dt>
        <dd>{{ report?.distro || 'unknown' }}</dd>
        <dt>Package manager</dt>
        <dd class="font-mono">{{ report?.manager || 'none found' }}</dd>
        <dt>Kernel</dt>
        <dd class="font-mono">{{ report?.kernel || 'unknown' }}</dd>
        <template v-for="u in units" :key="u.name">
          <dt>{{ u.name }}</dt>
          <dd>
            <span :class="unitClass(u)">{{ u.active }}, {{ u.enabled }}</span>
          </dd>
        </template>
        <dt>Addresses</dt>
        <dd>
          {{ owner }}
        </dd>
        <dt v-if="foreignUnits.length">Other networkd files</dt>
        <dd v-if="foreignUnits.length">
          <ul class="space-y-2">
            <li v-for="u in foreignUnits" :key="u.path" class="space-y-0.5">
              <div class="flex flex-wrap items-center gap-2">
                <span :class="u.severity === 'active' ? 'badge badge-warn' : 'badge'">{{
                  u.severity === 'active' ? 'active' : 'blocked'
                }}</span>
                <code class="font-mono text-code">{{ u.path }}</code>
                <span v-if="u.links?.length" class="text-ink-muted">
                  ({{ u.links.join(', ') }})
                </span>
                <ConfirmButton
                  v-if="canRemove(u)"
                  label="Remove"
                  :busy="removing === u.name"
                  :disabled="!auth.isAdmin || removing !== ''"
                  :title="auth.isAdmin ? undefined : adminOnly('remove', 'it')"
                  :question="`Remove ${u.name}?`"
                  :description="removeDescription(u)"
                  confirm-label="Remove"
                  @confirm="removeUnit(u.name)"
                />
              </div>
              <p v-if="unitNote(u)" class="text-sm text-ink-muted">
                {{ unitNote(u) }}
              </p>
            </li>
          </ul>
          <p v-if="waitForOwnership" class="mt-2 text-sm text-ink-muted">
            Unused files in /etc/systemd/network can be removed once Ostiole runs the network.
          </p>
        </dd>
        <dt>Bluetooth</dt>
        <dd>
          <span v-if="report?.bluetooth === 'loaded'" class="text-warn">
            loaded. Run <code class="font-mono text-code">ostiole repair</code> as root.
          </span>
          <span v-else>{{ report?.bluetooth === 'blocked' ? 'blocked' : 'none' }}</span>
        </dd>
        <dt>Services present</dt>
        <dd class="font-mono">{{ present || 'none' }}</dd>
        <dt v-if="missing">Missing</dt>
        <dd v-if="missing" class="font-mono">{{ missing }}</dd>
      </dl>

      <AppNotice v-if="removeOutput" kind="info" role="status">
        {{ removeOutput }}
      </AppNotice>
      <AppNotice v-if="report && !root">
        This daemon is not running as root, so it reports what it found and changes nothing.
      </AppNotice>
      <HandoverNotice :report="report" />

      <ErrorLine v-if="removeError || refresh.error.value">
        {{ removeError || refresh.error.value }}
      </ErrorLine>
    </div>
  </SectionCard>
</template>
