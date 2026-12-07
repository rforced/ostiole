<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'

import ClearLogButton from '@/components/ClearLogButton.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import LiveButton from '@/components/LiveButton.vue'
import RandomMacBadge from '@/components/RandomMacBadge.vue'
import SearchBox from '@/components/SearchBox.vue'
import SectionCard from '@/components/SectionCard.vue'
import SortHeader from '@/components/SortHeader.vue'
import SortSelect from '@/components/SortSelect.vue'
import type { SortColumn } from '@/components/sortTypes'
import ToggleRow from '@/components/ToggleRow.vue'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/async'
import { formatBytes, formatRate, formatWhen } from '@/lib/format'
import { keptLine } from '@/lib/log'
import { useSearch } from '@/lib/search'
import { byNumber, byText, byTime, useSort } from '@/lib/sort'
import { WINDOWS, deviceLabel, sinceLine, useTrafficStream } from '@/lib/traffic'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import DeviceDialog from '@/views/traffic/DeviceDialog.vue'
import type { TrafficDevice, TrafficDevices, TrafficEvent } from '@/lib/types.gen'

// Down and Up each sort by the rate, then by the window's total.
const DOWN: SortColumn[] = [
  ['down', 'Down'],
  ['downTotal', 'Down total'],
]
const UP: SortColumn[] = [
  ['up', 'Up'],
  ['upTotal', 'Up total'],
]
const COLUMNS: SortColumn[] = [['device', 'Device'], ...DOWN, ...UP, ['seen', 'Last seen']]

const auth = useAuthStore()
const config = useConfigStore()

/**
 * The switch, kept out of the draft while off. Destinations belong to
 * devices, so switching this off switches them off with it.
 */
const counting = computed({
  get: () => Boolean(config.draft?.traffic?.devices),
  set: (on: boolean) => {
    if (!config.draft) return
    const t = { ...(config.draft.traffic ?? {}) }
    if (on) t.devices = true
    else {
      delete t.devices
      if (t.destinations?.enabled) {
        const d = { ...t.destinations }
        delete d.enabled
        delete d.countries
        if (Object.keys(d).length) t.destinations = d
        else delete t.destinations
      }
    }
    if (Object.keys(t).length) config.draft.traffic = t
    else delete config.draft.traffic
  },
})
/** On in the draft, not yet in what the router runs. */
const unapplied = computed(() => counting.value && !config.saved?.traffic?.devices)
/** Written to files as well, as the draft has it. */
const filesOn = computed(() => Boolean(config.draft?.system?.logging?.files?.enabled))
/** Where the counts are kept, and what switching off takes with it. */
const intro = computed(() => {
  const kept = keptLine(filesOn.value)
  return config.draft?.traffic?.destinations?.enabled
    ? `${kept} Destinations switch off with it.`
    : kept
})

const win = ref('5m')
const live = ref(true)
/** The last read: {devices, counting, since, interval, now}. */
const state = ref<TrafficDevices | null>(null)

const read = useAsync(async () => {
  const w = win.value
  const r = await api.traffic.devices(w)
  if (w !== win.value) return
  state.value = r
})
onMounted(read.run)
watch(win, () => read.run())
// An apply that switches counting on or off is read at once.
watch(
  () => config.saved?.traffic?.devices,
  () => read.run(),
)

/** The last devices event, which an open device's chart takes its point from. */
const latest = ref<TrafficEvent | null>(null)
const stream = useTrafficStream<unknown, TrafficEvent>({
  // A device's totals move with every read of the connection table, so
  // the list is read again rather than patched.
  devices: (ev) => {
    if (!live.value) return
    latest.value = ev
    void read.run()
  },
  reopened: () => void read.run(),
})
watch(live, (on) => {
  if (on) void read.run()
})

const rows = computed(() => state.value?.devices ?? [])
const { query, shown } = useSearch(rows, (d) => ({
  values: [deviceLabel(d), d.interface, ...(d.addresses ?? [])],
  macs: d.mac ? [d.mac] : [],
}))
const sort = useSort(shown, {
  device: byText((d) => deviceLabel(d)),
  down: byNumber((d) => d.down),
  downTotal: byNumber((d) => d.totals.down),
  up: byNumber((d) => d.up),
  upTotal: byNumber((d) => d.totals.up),
  seen: byTime((d) => d.lastSeen),
})

const clear = useAsync(async () => {
  await api.traffic.clear()
  await read.run()
})
/** Kept in files as well, by the configuration the router runs. */
const inFiles = computed(() => Boolean(config.saved?.system?.logging?.files?.enabled))

const error = computed(
  () => read.error.value || clear.error.value || stream.error.value || state.value?.error,
)
const now = computed(() => (state.value ? Date.parse(state.value.now) / 1000 : 0))
/** The count is read less often than every five seconds on a big table. */
const stretched = computed(() => {
  const interval = state.value?.interval ?? 0
  return interval > 5 ? interval : 0
})
const since = computed(() => sinceLine(state.value?.since ?? '', win.value, now.value))
/** How far back the table reaches, and how often a big one is read. */
const reach = computed(() =>
  [since.value, stretched.value ? `Devices every ${stretched.value} s.` : '']
    .filter(Boolean)
    .join(' '),
)

const empty = computed(() => {
  if (!state.value) return 'Reading…'
  if (query.value.trim()) return `Nothing matches "${query.value.trim()}".`
  return 'No devices.'
})

const chosen = ref<TrafficDevice | null>(null)
const open = ref(false)
function show(d: TrafficDevice) {
  chosen.value = d
  open.value = true
}
</script>

<template>
  <div class="space-y-5">
    <SectionCard title="Counting" :intro="intro" :locked="auth.readOnly">
      <template #actions>
        <ToggleRow
          id="devices-enabled"
          v-model="counting"
          variant="switch"
          label="Enabled"
          aria-label="Counting enabled"
          :disabled="auth.readOnly"
        />
      </template>
      <template v-if="unapplied" #default>
        <p class="text-ink-muted">Apply the draft to start it.</p>
      </template>
    </SectionCard>

    <template v-if="state?.counting">
      <SectionCard title="Devices" :count="rows.length" :intro="reach" flush>
        <template #actions>
          <SortSelect :sort="sort" :columns="COLUMNS" />
          <LiveButton v-model="live" :failing="Boolean(error)" />
          <ClearLogButton
            name="traffic counts"
            :description="
              inFiles
                ? 'Every device and what it moved is forgotten, and every destination, files included. Counting carries on.'
                : 'Every device and what it moved is forgotten, and every destination. Counting carries on.'
            "
            :busy="clear.busy.value"
            @confirm="clear.run()"
          />
        </template>
        <div class="card-strip-row">
          <select v-model="win" class="input w-48 max-sm:w-full" aria-label="Window">
            <option v-for="w in WINDOWS" :key="w.value" :value="w.value">{{ w.label }}</option>
          </select>
          <SearchBox
            v-model="query"
            placeholder="name, address, MAC, or interface"
            :shown="shown.length"
            :total="rows.length"
          />
          <ErrorLine v-if="error">{{ error }}</ErrorLine>
        </div>
        <!-- On a phone a device is three lines: who, what it moves, and
             where and when. The row's ::before breaks them. -->
        <table class="table table-flow">
          <thead>
            <tr>
              <SortHeader by="device" :sort="sort">Device</SortHeader>
              <SortHeader :columns="DOWN" :sort="sort" class="text-right" />
              <SortHeader :columns="UP" :sort="sort" class="text-right" />
              <th>Interface</th>
              <SortHeader by="seen" :sort="sort">Last seen</SortHeader>
            </tr>
          </thead>
          <tbody>
            <tr v-if="!sort.sorted.value.length">
              <td colspan="5" class="text-ink-muted">{{ empty }}</td>
            </tr>
            <tr
              v-for="d in sort.sorted.value"
              :key="d.id"
              class="max-sm:before:order-4 max-sm:before:basis-full max-sm:before:content-['']"
            >
              <td class="max-sm:order-1 max-sm:basis-full">
                <button type="button" class="link font-medium" @click="show(d)">
                  {{ deviceLabel(d) }}
                </button>
                <div v-if="!d.router" class="flex items-center gap-1.5 text-xs text-ink-muted">
                  <template v-if="d.mac">
                    <span class="font-mono">{{ d.mac }}</span>
                    <RandomMacBadge :mac="d.mac" />
                  </template>
                  <span v-else class="font-mono">{{ d.addresses?.[0] }}</span>
                </div>
              </td>
              <td
                class="num max-sm:order-2 max-sm:text-left max-sm:before:mr-1 max-sm:before:content-['↓']"
              >
                {{ formatRate(d.down) }}
                <div class="text-xs text-ink-muted max-sm:inline max-sm:ml-1">
                  {{ formatBytes(d.totals.down) }}
                </div>
              </td>
              <td
                class="num max-sm:order-3 max-sm:text-left max-sm:before:mr-1 max-sm:before:content-['↑']"
              >
                {{ formatRate(d.up) }}
                <div class="text-xs text-ink-muted max-sm:inline max-sm:ml-1">
                  {{ formatBytes(d.totals.up) }}
                </div>
              </td>
              <td class="font-mono text-code max-sm:order-5 max-sm:text-ink-muted">
                {{ d.interface }}
              </td>
              <td class="when max-sm:order-6">
                {{ formatWhen(d.lastSeen) }}
              </td>
            </tr>
          </tbody>
        </table>
      </SectionCard>
    </template>

    <DeviceDialog
      v-model:open="open"
      :device="chosen"
      :window="win"
      :latest="latest"
      :live="live"
    />
  </div>
</template>
