<script setup lang="ts">
import { Plus } from '@lucide/vue'
import { computed, onMounted, ref } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import AppNotice from '@/components/AppNotice.vue'
import ConfirmButton from '@/components/ConfirmButton.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import FormField from '@/components/FormField.vue'
import ListContentsDialog from '@/components/ListContentsDialog.vue'
import RefreshButton from '@/components/RefreshButton.vue'
import SectionCard from '@/components/SectionCard.vue'
import SortHeader from '@/components/SortHeader.vue'
import SortSelect from '@/components/SortSelect.vue'
import type { SortColumn } from '@/components/sortTypes'
import ToggleRow from '@/components/ToggleRow.vue'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/async'
import { formatCount, formatWhen } from '@/lib/format'
import type {
  AIService,
  BlockingLimitsInfo,
  BlockingState,
  BlockList,
  DnsblockReport,
  DnsblockStatus,
} from '@/lib/types.gen'
import { byNumber, byText, byTime, useSort } from '@/lib/sort'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import BlockListDialog from '@/views/services/dns/BlockListDialog.vue'

const auth = useAuthStore()
const config = useConfigStore()
const blocking = computed(() => config.ensureBlocking())
const dnsOn = computed(() => Boolean(config.draft?.services?.dns?.enabled))

/** NXDOMAIN is the default, and the default is left out of the model. */
const mode = computed({
  get: () => blocking.value.mode ?? 'nxdomain',
  set: (v) => {
    if (v === 'nxdomain') delete blocking.value.mode
    else blocking.value.mode = v
  },
})

const editing = ref<BlockList | null>(null)
const open = ref(false)
const status = ref<BlockingState | null>(null)
/** Which refresh is in flight: 'all', a list name, or nothing. */
const which = ref('')
const note = ref('')

/** What the router has actually fetched, keyed by list name. */
const fetched = computed<Record<string, DnsblockStatus>>(() =>
  Object.fromEntries((status.value?.lists ?? []).map((s) => [s.name, s])),
)

/**
 * The lists the router knows about. A list added to the draft and not applied
 * yet is not one of them, and refreshing it would only report that it does
 * not exist, so the row says so instead of offering the button.
 */
const applied = computed(() => new Set((status.value?.lists ?? []).map((s) => s.name)))
const limits = computed<Partial<BlockingLimitsInfo>>(() => status.value?.limits ?? {})
/** What each list has actually refused; empty while the query log is off. */
const counts = computed(() => status.value?.counts ?? {})
const ceiling = computed(() => limits.value.maxDomains ?? 1000000)
/** What the lists come to added together, before merging. */
const total = computed(() => status.value?.totals?.domains ?? 0)
/** What the last installed merge came to: the number that costs memory. */
const blocked = computed(() => status.value?.totals?.blocked ?? 0)
const memoryMB = computed(() => status.value?.totals?.estimatedMemoryMb ?? 0)

const COLUMNS: SortColumn[] = [
  ['name', 'List'],
  ['names', 'Names'],
  ['blocked', 'Blocked'],
  ['source', 'Source'],
  ['fetched', 'Fetched'],
]

/**
 * Whether the ceiling is in the way. The merged number is the one that
 * counts; before a first merge there is only the sum of the lists, which
 * overstates it by however much they overlap.
 */
const overCeiling = computed(() => (blocked.value || total.value) > ceiling.value)

/** The ceiling, with the default left out of the model when unchanged. */
const maxDomains = computed({
  get: () => blocking.value.maxDomains ?? limits.value.defaultMax ?? 1000000,
  set: (v) => {
    const n = Number(v)
    if (!n || n === limits.value.defaultMax) delete blocking.value.maxDomains
    else blocking.value.maxDomains = n
  },
})

/** What a ceiling of n names would cost in memory, in whole MB. */
function costMB(n: number) {
  return Math.round((n * (limits.value.bytesPerName ?? 90)) / (1024 * 1024))
}

const load = useAsync(async () => {
  status.value = await api.blocking.status()
})
/** The AI services this release knows, for the lists made of them. */
const aiTable = ref<AIService[] | null>(null)
const loadAI = useAsync(async () => {
  aiTable.value = await api.blocking.aiServices()
})
onMounted(() => {
  void load.run()
  void loadAI.run()
})

const aiByID = computed(() => new Map((aiTable.value ?? []).map((s) => [s.id, s])))
/** How many names a list of AI services comes to, as the draft has it. */
function aiNames(l: BlockList) {
  if (!aiTable.value) {
    const applied = fetched.value[l.name]
    return applied?.services?.length ? applied.domains : undefined
  }
  return (l.aiServices ?? []).reduce((n, id) => n + (aiByID.value.get(id)?.domains?.length ?? 0), 0)
}

const refresh = useAsync(async (name: string) => {
  which.value = name || 'all'
  note.value = ''
  try {
    if (name) {
      await api.blocking.refresh(name)
      await load.run()
    } else {
      // The refresh answers with the state it left behind, and a report of
      // what it did, so a pass that fetched nothing can say why.
      status.value = await api.blocking.refreshAll()
      note.value = describe(status.value?.report)
    }
  } finally {
    which.value = ''
  }
})

/** Turns a refresh report into the sentence to show under the buttons. */
function describe(report?: DnsblockReport) {
  if (!report) return ''
  if (report.note) return report.note
  const parts = []
  if (report.fetched?.length) parts.push(`${report.fetched.length} updated`)
  if (report.unchanged?.length) parts.push(`${report.unchanged.length} unchanged`)
  const failed = Object.keys(report.failed ?? {})
  if (failed.length) parts.push(`${failed.length} failed`)
  if (!parts.length) return 'Nothing to fetch.'
  return `Refreshed: ${parts.join(', ')}.`
}

/** A table that failed to load is asked for again when a dialog opens. */
function retryAI() {
  if (!aiTable.value && !loadAI.busy.value) void loadAI.run()
}
function add() {
  editing.value = null
  open.value = true
  retryAI()
}
function edit(l: BlockList) {
  editing.value = l
  open.value = true
  retryAI()
}

/** The list whose names are open. */
const showing = ref<BlockList | null>(null)
const showingOpen = ref(false)
function show(l: BlockList) {
  showing.value = l
  showingOpen.value = true
}
async function readNames(q: string, offset: number, limit: number) {
  const page = (await api.blocking.names(showing.value?.name ?? '', { q, offset, limit })) as {
    names: string[]
  }
  return { ...page, items: page.names }
}

/** Where a list's names come from, for the table. */
function source(l: BlockList) {
  if (l.aiServices?.length) {
    return `AI services: ${l.aiServices.map((id) => aiByID.value.get(id)?.name ?? id).join(', ')}`
  }
  if (l.url) return l.url
  return 'loaded by hand'
}

/** In the order they were added until a header says otherwise. */
const sort = useSort(() => config.blockLists, {
  name: byText((l) => l.name),
  names: byNumber((l) => (l.aiServices?.length ? aiNames(l) : fetched.value[l.name]?.domains)),
  blocked: byNumber((l) => counts.value[l.name]?.blocked),
  source: byText(source),
  fetched: byTime((l) => fetched.value[l.name]?.fetchedAt),
})
const lists = sort.sorted
</script>

<template>
  <div class="space-y-5">
    <SectionCard title="Block Lists" :locked="auth.readOnly">
      <template #actions>
        <ToggleRow
          v-model="blocking.enabled"
          variant="switch"
          label="Enabled"
          aria-label="Block lists enabled"
          :disabled="auth.readOnly"
        />
      </template>
      <div class="space-y-4">
        <AppNotice v-if="blocking.enabled && !dnsOn">
          The DNS server is off, so nothing is refused. Turn it on under
          <RouterLink to="/services/dns" class="link">Services › DNS › Resolver</RouterLink>.
        </AppNotice>
        <FormField
          id="block-mode"
          label="Blocked names are answered with"
          hint="NXDOMAIN fails immediately. A null address is easier to spot in a capture."
          class="max-w-md"
        >
          <select id="block-mode" v-model="mode" class="input">
            <option value="nxdomain">NXDOMAIN, no such name</option>
            <option value="null">0.0.0.0 and ::, a null address</option>
          </select>
        </FormField>
        <FormField
          id="block-max"
          label="Ceiling on merged names"
          :hint="`About ${costMB(maxDomains)} MB of memory at that many. Default ${formatCount(limits.defaultMax ?? 1000000)}.`"
          class="max-w-md"
        >
          <input
            id="block-max"
            v-model.number="maxDomains"
            type="number"
            min="1000"
            :max="limits.hardMax ?? 25000000"
            step="50000"
            class="input w-32 font-mono max-sm:w-full"
          />
        </FormField>
        <p class="max-w-2xl text-ink-muted">
          Overlapping lists merge down a long way. Raise this no further than the memory on this
          router goes.
        </p>
      </div>
    </SectionCard>

    <SectionCard
      title="Lists"
      :count="config.blockLists.length"
      intro="A name on a list blocks everything under it. Names to let back through go under Exceptions."
      flush
    >
      <template #actions>
        <SortSelect :sort="sort" :columns="COLUMNS" />
        <template v-if="!auth.readOnly">
          <RefreshButton
            v-if="config.blockLists.some((l) => l.url)"
            :busy="refresh.busy.value"
            :updated-at="refresh.updatedAt.value"
            label="Refresh lists"
            @click="refresh.run('')"
          />
          <button type="button" class="btn-secondary" :disabled="refresh.busy.value" @click="add">
            <Plus class="size-4" aria-hidden="true" /> Add list
          </button>
        </template>
      </template>
      <div class="card-strip space-y-1 empty:hidden">
        <p v-if="total" class="text-ink-muted">
          {{ formatCount(total) }} names across the lists that are on.
          <template v-if="blocked">
            {{ formatCount(blocked) }} after merging, about {{ memoryMB }} MB of memory.
          </template>
          <template v-else>Nothing has been merged yet.</template>
          <template v-if="overCeiling"
            >&nbsp;<span class="badge badge-warn"
              >over the ceiling of {{ formatCount(ceiling) }}</span
            >
          </template>
        </p>
        <ErrorLine v-if="refresh.error.value || load.error.value">
          {{ refresh.error.value || load.error.value }}
        </ErrorLine>
        <p v-else-if="which === 'all'" aria-live="polite" class="text-ink-muted">
          Fetching every list. Nothing is installed until they are all in.
        </p>
        <p v-else-if="note" aria-live="polite" class="text-ink-muted">{{ note }}</p>
      </div>
      <table class="table table-stack">
        <thead>
          <tr>
            <SortHeader by="name" :sort="sort">List</SortHeader>
            <th>On</th>
            <SortHeader class="text-right" by="names" :sort="sort">Names</SortHeader>
            <SortHeader
              class="text-right"
              by="blocked"
              :sort="sort"
              title="Counts need the query log."
            >
              Blocked
            </SortHeader>
            <SortHeader by="source" :sort="sort">Source</SortHeader>
            <SortHeader by="fetched" :sort="sort">Fetched</SortHeader>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!config.blockLists.length">
            <td colspan="7" class="text-ink-muted">
              No lists. "Add list" offers the well-known ones.
            </td>
          </tr>
          <tr
            v-for="l in lists"
            :key="l.name"
            :class="{ 'row-changed': config.isChanged('blocking.lists', l.name) }"
          >
            <td class="font-mono font-medium" data-label="">
              {{ l.name }}
              <div v-if="l.description" class="font-sans text-xs font-normal text-ink-muted">
                {{ l.description }}
              </div>
            </td>
            <td data-label="On">
              <label
                class="max-sm:-my-3 max-sm:inline-flex max-sm:min-h-11 max-sm:min-w-11 max-sm:items-center"
              >
                <input
                  type="checkbox"
                  class="checkbox"
                  :checked="l.enabled"
                  :disabled="auth.readOnly"
                  :aria-label="`${l.name} enabled`"
                  @change="
                    config.upsertBlockList({
                      ...l,
                      enabled: ($event.target as HTMLInputElement).checked,
                    })
                  "
                />
              </label>
            </td>
            <td class="num font-mono text-code" data-label="Names">
              <template v-if="l.aiServices?.length">
                <template v-if="aiNames(l) != null">{{ formatCount(aiNames(l) ?? 0) }}</template>
                <span v-else class="text-ink-muted">&mdash;</span>
              </template>
              <template v-else-if="fetched[l.name]?.fetchedAt">
                <button
                  v-if="fetched[l.name]?.domains"
                  type="button"
                  class="link"
                  :aria-label="`${formatCount(fetched[l.name]?.domains ?? 0)} names on ${l.name}`"
                  @click="show(l)"
                >
                  {{ formatCount(fetched[l.name]?.domains ?? 0) }}
                </button>
                <template v-else>0</template>
                <div v-if="fetched[l.name]?.skipped" class="text-ink-muted">
                  {{ formatCount(fetched[l.name]?.skipped ?? 0) }}
                  {{ fetched[l.name]?.skipped === 1 ? 'line' : 'lines' }} skipped
                </div>
              </template>
              <span v-else-if="!applied.has(l.name)" class="text-ink-muted"> not applied yet </span>
              <span v-else class="text-ink-muted">not fetched yet</span>
            </td>
            <td class="num text-code" data-label="Blocked">
              <template v-if="counts[l.name]">
                {{ formatCount(counts[l.name]?.blocked ?? 0) }}
                <div v-if="counts[l.name]?.alone" class="text-xs text-ink-muted">
                  {{ formatCount(counts[l.name]?.alone ?? 0) }} only here
                </div>
              </template>
              <span v-else class="text-ink-muted">&mdash;</span>
            </td>
            <td class="max-w-xs max-sm:max-w-none" data-label="Source">
              <div
                class="text-code text-ink-muted"
                :class="l.aiServices?.length ? 'break-words' : 'font-mono break-all'"
              >
                {{ source(l) }}
              </div>
              <div
                v-if="!l.aiServices?.length && fetched[l.name]?.format"
                class="text-xs text-ink-muted"
              >
                read as {{ fetched[l.name]?.format }}
              </div>
            </td>
            <td class="text-code" data-label="Fetched">
              <span v-if="l.aiServices?.length" class="text-ink-muted">built in</span>
              <span v-else-if="fetched[l.name]?.lastError" class="text-sm text-bad">
                {{ fetched[l.name]?.lastError }}
              </span>
              <template v-else>
                <span class="inline-flex items-center gap-1.5">
                  <span class="when">{{ formatWhen(fetched[l.name]?.fetchedAt, 'never') }}</span>
                  <span v-if="fetched[l.name]?.stale" class="badge badge-warn">stale</span>
                </span>
              </template>
            </td>
            <td class="actions" data-label="">
              <ActionButton
                v-if="l.url && applied.has(l.name) && !auth.readOnly"
                kind="link"
                label="Refresh"
                busy-label="Refreshing…"
                :busy="which === l.name"
                :disabled="refresh.busy.value"
                @click="refresh.run(l.name)"
              />
              <button
                type="button"
                class="link-action"
                :disabled="refresh.busy.value"
                @click="edit(l)"
              >
                {{ auth.readOnly ? 'View' : 'Edit' }}
              </button>
              <ConfirmButton
                :disabled="refresh.busy.value"
                label="Delete"
                :question="`Delete list ${l.name}?`"
                :description="l.description"
                @confirm="config.removeBlockList(l.name)"
              />
            </td>
          </tr>
        </tbody>
      </table>
    </SectionCard>

    <BlockListDialog
      v-model:open="open"
      :list="editing"
      :services="aiTable"
      :services-error="loadAI.error.value"
    />
    <ListContentsDialog
      v-model:open="showingOpen"
      :title="`Names on ${showing?.name ?? ''}`"
      label="Names"
      placeholder="name"
      :read="readNames"
    />
  </div>
</template>
