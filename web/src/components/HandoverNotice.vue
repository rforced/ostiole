<script setup lang="ts">
import { computed } from 'vue'
import type { PropType } from 'vue'

import AppNotice from '@/components/AppNotice.vue'
import type { HostReport } from '@/lib/types.gen'

/**
 * Who has the router's addresses, as the host report says. It reports and
 * starts nothing: the handover is a command on the router, because it can
 * drop the session that asks for it.
 */
const props = defineProps({
  report: { type: Object as PropType<HostReport | null>, default: null },
})

const network = computed(() => props.report?.network)
const managers = computed(() => network.value?.managers?.join(', ') ?? '')
// A handover waits to be confirmed when networkd runs: NetworkState.Waiting in
// internal/host, the one test a prompt to confirm rests on. A timer armed over
// a stopped networkd has nothing to confirm, and the revert puts the old
// manager back when it fires.
const pending = computed(() => network.value?.pending === true && network.value.owned !== true)
const waiting = computed(() => pending.value && network.value?.networkd === 'active')
const stalled = computed(() => pending.value && !waiting.value)
const reverting = computed(() => network.value?.reverting === true)
const switching = computed(() => network.value?.switching === true)
const notOurs = computed(
  () =>
    props.report?.root === true &&
    network.value?.backend !== 'none' &&
    network.value?.owned === false,
)
const stillWithManager = computed(() => notOurs.value && managers.value !== '')
// No manager to name, and networkd not running to take Ostiole's units either.
const nobodyApplying = computed(
  () => notOurs.value && managers.value === '' && network.value?.networkd !== 'active',
)
</script>

<template>
  <AppNotice v-if="reverting">
    A revert is under way: the router's addresses are being returned to
    {{ managers || 'the previous network manager' }}. Nothing is left to confirm.
  </AppNotice>
  <AppNotice v-else-if="switching">
    A handover is under way: the router's addresses are moving to the network service. Once it ends,
    on the console:
    <code class="font-mono text-code">ostiole takeover --network --confirm</code> keeps it.
  </AppNotice>
  <AppNotice v-else-if="waiting">
    A handover is waiting. On the console:
    <code class="font-mono text-code">ostiole takeover --network --confirm</code> keeps it, or the
    previous manager comes back on its own.
  </AppNotice>
  <AppNotice v-else-if="stalled">
    The network service is stopped while a revert timer is armed. When the timer fires, the revert
    puts the previous network manager back.
  </AppNotice>
  <AppNotice v-else-if="stillWithManager || nobodyApplying">
    <template v-if="stillWithManager">
      Addressing is still with {{ managers }}, so interface settings will not take effect.
    </template>
    <template v-else>
      Ostiole does not have this router's addresses and the network service is not running, so
      interface settings will not take effect.
    </template>
    On the router: <code class="font-mono text-code">ostiole takeover --network</code>, then
    <code class="font-mono text-code">ostiole takeover --network --confirm</code> from a second
    session within three minutes.
  </AppNotice>
</template>
