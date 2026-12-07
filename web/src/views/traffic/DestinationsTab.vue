<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'

import ClearLogButton from '@/components/ClearLogButton.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import LiveButton from '@/components/LiveButton.vue'
import LoadMore from '@/components/LoadMore.vue'
import LogRetention from '@/components/LogRetention.vue'
import SearchBox from '@/components/SearchBox.vue'
import SectionCard from '@/components/SectionCard.vue'
import SortHeader from '@/components/SortHeader.vue'
import SortSelect from '@/components/SortSelect.vue'
import type { SortColumn } from '@/components/sortTypes'
import ToggleRow from '@/components/ToggleRow.vue'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/async'
import { formatBytes, formatCount, formatWhen } from '@/lib/format'
import { SETTLE_MS, heldLine, keptLine } from '@/lib/log'
import { byNumber, byText, byTime, useSort } from '@/lib/sort'
import { DESTINATION_WINDOWS, deviceLabel, serviceLabel, useTrafficStream } from '@/lib/traffic'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import type {
  Config,
  DestinationRow,
  ModelTrafficDestinations,
  ServerTrafficDestinations,
  TrafficDevice,
} from '@/lib/types.gen'

// The server sorts; the columns only say which way each runs first.
const TRAFFIC: SortColumn[] = [
  ['total', 'Total'],
  ['down', 'Down'],
  ['up', 'Up'],
]
const COLUMNS: SortColumn[] = [
  ...TRAFFIC,
  ['destination', 'Destination'],
  ['device', 'Device'],
  ['service', 'Service'],
  ['connections', 'Connections'],
  ['lastSeen', 'Last seen'],
]

const auth = useAuthStore()
const config = useConfigStore()

const traffic = computed(() => config.draft?.traffic ?? {})
const devicesOn = computed(() => Boolean(traffic.value.devices))
const destinations = computed(() => traffic.value.destinations ?? {})
/** Out of the draft while every value is the default. */
function setDestinations(d: ModelTrafficDestinations) {
  if (!config.draft) return
  const t = { ...traffic.value }
  if (Object.keys(d).length) t.destinations = d
  else delete t.destinations
  if (Object.keys(t).length) config.draft.traffic = t
  else delete config.draft.traffic
}
const enabled = computed({
  get: () => Boolean(destinations.value.enabled),
  set: (on) => {
    const d = { ...destinations.value }
    if (on) d.enabled = true
    else delete d.enabled
    setDestinations(d)
  },
})
/** Whether a configuration records destinations: on, with devices counted. */
const recording = (c: Config | null) =>
  Boolean(c?.traffic?.devices && c.traffic.destinations?.enabled)
/** On in the draft, not yet in what the router runs. */
const unapplied = computed(() => recording(config.draft) && !recording(config.saved))
/** Written to files as well, as the draft has it. */
const filesOn = computed(() => Boolean(config.draft?.system?.logging?.files?.enabled))
/** Entries, beside the switch. */
const retention = computed({
  get: () => {
    const rest = { ...destinations.value }
    delete rest.enabled
    return rest
  },
  set: (v) => setDestinations(destinations.value.enabled ? { enabled: true, ...v } : { ...v }),
})

const win = ref('24h')
const device = ref('')
const query = ref('')
const live = ref(true)
/** The last first page. */
const page = ref<ServerTrafficDestinations | null>(null)
const rows = ref<DestinationRow[]>([])
/** The devices the filter offers. */
const devices = ref<TrafficDevice[]>([])
const sort = useSort<DestinationRow>(
  () => [],
  {
    total: byNumber(() => 0),
    down: byNumber(() => 0),
    up: byNumber(() => 0),
    destination: byText(() => ''),
    device: byText(() => ''),
    service: byText(() => ''),
    connections: byNumber(() => 0),
    lastSeen: byTime(() => null),
  },
  { by: 'total' },
)

function params(offset = 0) {
  const p: {
    window: string
    sort?: string
    dir?: string
    device?: string
    q?: string
    offset?: number
  } = { window: win.value }
  const { by, dir } = sort.order.value
  if (by) p.sort = by
  if (dir) p.dir = dir
  if (device.value) p.device = device.value
  if (query.value.trim()) p.q = query.value.trim()
  if (offset) p.offset = offset
  return p
}

const rowKey = (r: DestinationRow) => `${r.device} ${r.destination} ${r.protocol} ${r.port}`

/** Counts the reads, so a page asked before one is known to be stale. */
let reads = 0
const read = useAsync(async () => {
  reads++
  const p = await api.traffic.destinations(params())
  reads++
  page.value = p
  rows.value = p.entries ?? []
})
const more = useAsync(async () => {
  if (!page.value?.more) return
  // Reading past the first page is reading history, so Live stops.
  live.value = false
  const asked = reads
  const p = await api.traffic.destinations(params(page.value.next))
  if (asked !== reads) return
  page.value = { ...page.value, more: p.more, next: p.next }
  // A row that moved down since the last page is already held.
  const held = new Set(rows.value.map(rowKey))
  rows.value = [...rows.value, ...(p.entries ?? []).filter((r) => !held.has(rowKey(r)))]
})
const readDevices = useAsync(async () => {
  devices.value = (await api.traffic.devices('24h')).devices ?? []
})
/** Empties the router's destinations, their files included, and reads again. */
const clear = useAsync(async () => {
  await api.traffic.clearDestinations()
  await read.run()
})
onMounted(() => {
  void read.run()
  void readDevices.run()
})
watch([win, device, sort.order], () => read.run())
let settle = 0
watch(query, () => {
  window.clearTimeout(settle)
  settle = window.setTimeout(() => void read.run(), SETTLE_MS)
})
watch(
  () => config.saved?.traffic?.destinations?.enabled,
  () => read.run(),
)

// Each read of the connection table moves the counts: read the first page
// again while Live is on.
const stream = useTrafficStream({
  devices: () => {
    if (live.value) void read.run()
  },
  reopened: () => void read.run(),
})
watch(live, (on) => {
  if (on) void read.run()
})

const running = computed(() => Boolean(page.value?.enabled))
const error = computed(
  () =>
    read.error.value ||
    more.error.value ||
    clear.error.value ||
    stream.error.value ||
    readDevices.error.value,
)
/** Five columns always, and Device unless one is chosen. */
const columnCount = computed(() => 5 + (device.value ? 0 : 1))
const empty = computed(() => {
  if (!page.value) return 'Reading…'
  if (query.value.trim()) return `Nothing matches "${query.value.trim()}".`
  return 'No destinations.'
})
</script>

<template>
  <div class="space-y-5">
    <LogRetention
      v-model="retention"
      log="destinations"
      title="Recording"
      :intro="keptLine(filesOn)"
      :off="!enabled"
    >
      <template #actions>
        <ToggleRow
          id="destinations-enabled"
          v-model="enabled"
          variant="switch"
          label="Enabled"
          aria-label="Recording enabled"
          :disabled="auth.readOnly || (!devicesOn && !enabled)"
        />
      </template>
      <p v-if="unapplied" class="text-ink-muted">Apply the draft to start it.</p>
      <template v-if="!devicesOn" #off>Needs counting under Traffic › Usage › Devices.</template>
    </LogRetention>

    <template v-if="running">
      <SectionCard title="Destinations" flush>
        <template #intro>
          {{ page ? heldLine(page.held, page.oldest) : '' }}
        </template>
        <template #actions>
          <SortSelect :sort="sort" :columns="COLUMNS" />
          <LiveButton v-model="live" :failing="Boolean(error)" />
          <ClearLogButton
            name="destinations"
            noun="destination"
            :busy="clear.busy.value"
            @confirm="clear.run()"
          />
        </template>
        <div class="card-strip-row">
          <select v-model="win" class="input w-48 max-sm:w-full" aria-label="Window">
            <option v-for="w in DESTINATION_WINDOWS" :key="w.value" :value="w.value">
              {{ w.label }}
            </option>
          </select>
          <select v-model="device" class="input w-48 max-sm:w-full" aria-label="Device">
            <option value="">All devices</option>
            <option v-for="d in devices" :key="d.id" :value="d.id">{{ deviceLabel(d) }}</option>
          </select>
          <SearchBox v-model="query" placeholder="name, address, service, or device" />
          <ErrorLine v-if="error">{{ error }}</ErrorLine>
        </div>
        <!-- On a phone a destination is two lines: what, and how much. -->
        <table class="table table-flow">
          <thead>
            <tr>
              <SortHeader by="destination" :sort="sort">Destination</SortHeader>
              <SortHeader v-if="!device" by="device" :sort="sort">Device</SortHeader>
              <SortHeader by="service" :sort="sort">Service</SortHeader>
              <SortHeader :columns="TRAFFIC" :sort="sort" class="num" />
              <SortHeader by="connections" :sort="sort" class="num">Connections</SortHeader>
              <SortHeader by="lastSeen" :sort="sort">Last seen</SortHeader>
            </tr>
          </thead>
          <tbody>
            <tr v-if="!rows.length">
              <td :colspan="columnCount" class="text-ink-muted">{{ empty }}</td>
            </tr>
            <tr
              v-for="r in rows"
              :key="rowKey(r)"
              class="max-sm:before:order-4 max-sm:before:basis-full max-sm:before:content-['']"
            >
              <td class="max-w-72 max-sm:order-1 max-sm:max-w-none max-sm:basis-full">
                <div class="truncate font-medium">{{ r.destination }}</div>
                <div
                  v-if="r.address && r.address !== r.destination"
                  class="font-mono text-xs text-ink-muted"
                >
                  {{ r.address }}
                </div>
              </td>
              <td v-if="!device" class="max-sm:order-2">
                {{ r.device === 'router' ? 'This router' : r.deviceName || r.device }}
              </td>
              <td class="max-sm:order-3 max-sm:text-ink-muted">{{ serviceLabel(r) }}</td>
              <td class="num max-sm:order-5">
                {{ formatBytes(r.down + r.up) }}
                <div class="text-xs text-ink-muted max-sm:inline max-sm:ml-1">
                  ↓ {{ formatBytes(r.down) }} ↑ {{ formatBytes(r.up) }}
                </div>
              </td>
              <td class="num max-sm:order-6">
                {{ formatCount(r.connections) }}
              </td>
              <td class="when max-sm:order-7">
                {{ formatWhen(r.lastSeen) }}
              </td>
            </tr>
          </tbody>
        </table>
        <LoadMore
          :more="Boolean(page?.more)"
          :busy="more.busy.value"
          :rows="rows.length"
          @load="more.run()"
        />
      </SectionCard>
    </template>
  </div>
</template>
