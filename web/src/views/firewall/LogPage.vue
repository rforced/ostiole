<script setup lang="ts">
import { computed, ref } from 'vue'

import ClearLogButton from '@/components/ClearLogButton.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import LiveButton from '@/components/LiveButton.vue'
import LoadMore from '@/components/LoadMore.vue'
import LogRetention from '@/components/LogRetention.vue'
import SearchBox from '@/components/SearchBox.vue'
import SectionCard from '@/components/SectionCard.vue'
import ToggleRow from '@/components/ToggleRow.vue'
import { ApiError, api } from '@/lib/api'
import { emptyText, useAsync } from '@/lib/async'
import { actionTone } from '@/lib/badge'
import { formatWhen } from '@/lib/format'
import { accessNames, endpoint, fwlogInfo, fwlogValues, matchedLabel } from '@/lib/fwlog'
import { heldLine, useLog } from '@/lib/log'
import type { FirewallLog, FwlogEntry, Management } from '@/lib/types.gen'
import { logTargetKey, useCanExplainLogs } from '@/stores/aiExplain'
import { useConfigStore } from '@/stores/config'
import ExplainDialog from '@/views/firewall/ai/ExplainDialog.vue'

const config = useConfigStore()
const access = computed(() => accessNames(config.proxy))
const canExplainLogs = useCanExplainLogs()

const management = computed<Partial<Management>>(() => config.draft?.system?.management ?? {})
/** The retention, kept out of the model while every field is the default. */
const retention = computed({
  get: () => management.value.firewallLog ?? {},
  set: (v: FirewallLog) => {
    const m = config.draft?.system.management
    if (!m) return
    if (Object.keys(v).length) m.firewallLog = v
    else delete m.firewallLog
  },
})
const logDrops = computed({
  get: () => Boolean(management.value.logDefaultDrops),
  set: (on: boolean) => {
    const m = config.draft?.system.management
    if (!m) return
    if (on) m.logDefaultDrops = true
    else delete m.logDefaultDrops
  },
})

const show = ref('all')
const card = ref<HTMLElement | null>(null)

/**
 * Blocked covers drop and reject. A packet logged by a ruleset written
 * before the verdict went into the prefix has no action to go on, so it
 * shows either way rather than being hidden on a guess, as the router
 * reads it.
 */
function chosen(e: FwlogEntry) {
  if (show.value === 'all' || !e.action) return true
  return show.value === 'blocked' ? e.action !== 'accept' : e.action === 'accept'
}

const log = useLog<FwlogEntry>({
  read: async (params, signal) => {
    try {
      return await api.log.entries(params, signal)
    } catch (e) {
      if (e instanceof ApiError && e.status === 503)
        throw new Error('The firewall log needs the daemon to run as root.', { cause: e })
      throw e
    }
  },
  stream: '/api/v1/log/stream',
  filters: () => (show.value === 'all' ? {} : { show: show.value }),
  keep: chosen,
  values: (e) => fwlogValues(e, access.value),
  top: card,
})
const { rows, query, live, explainFrom } = log

function canExplainRow(e: FwlogEntry) {
  return (
    canExplainLogs.value &&
    (e.action === 'drop' || e.action === 'reject') &&
    e.kind !== 'other' &&
    e.family !== 'other' &&
    Boolean(e.src || e.dst) &&
    explainFrom.value > 0 &&
    (e.seq ?? 0) >= explainFrom.value
  )
}

/** Stays mounted once opened so closing keeps its transition. */
const explaining = ref(false)
const explainOpen = ref(false)
const explainEntry = ref<FwlogEntry | null>(null)
const explainLog = computed(() =>
  explainEntry.value?.seq ? { seq: explainEntry.value.seq, time: explainEntry.value.time } : null,
)
const explainTarget = computed(() => (explainLog.value ? logTargetKey(explainLog.value) : ''))
function openExplain(e: FwlogEntry) {
  explainEntry.value = e
  explaining.value = true
  explainOpen.value = true
}

/** Empties the router's log, its files included, and reads it again. */
const clear = useAsync(async () => {
  await api.log.clear()
  await log.reload()
})
/** Kept in files as well, by the configuration the router runs. */
const inFiles = computed(() => Boolean(config.saved?.system?.logging?.files?.enabled))

const error = computed(() => log.error.value || clear.error.value || log.streamError.value)
const label = (e: FwlogEntry) => matchedLabel(e, access.value)

const empty = computed(() => {
  const q = query.value.trim()
  if (q) return emptyText(log, `Nothing matches "${q}".`)
  return emptyText(log, show.value === 'all' ? 'No packets.' : 'Nothing matches this view.')
})
</script>

<template>
  <div class="space-y-5">
    <LogRetention v-model="retention" log="firewall" title="Firewall Log">
      <ToggleRow
        v-model="logDrops"
        label="Log dropped packets"
        hint="The default for every interface, covering the drops this router makes on its own.
          Any one interface can say otherwise under Interfaces › Interfaces, and any zone can under
          Interfaces › Zones. Each drop logs at most 10 packets a second, and Firewall › Rules still
          counts every one."
      />
    </LogRetention>

    <SectionCard ref="card" title="Log" flush>
      <template #intro>
        {{ log.updatedAt.value ? heldLine(log.held.value, log.oldest.value, inFiles) : '' }}
        <template v-if="inFiles">Older ones are read from the files.</template>
        <template v-else>Kept in memory, so a restart empties it.</template>
      </template>
      <template #actions>
        <LiveButton v-model="live" :failing="Boolean(error)" />
        <ClearLogButton
          name="firewall log"
          noun="packet"
          :busy="clear.busy.value"
          @confirm="clear.run()"
        />
      </template>
      <div class="card-strip-row">
        <select v-model="show" class="input w-48 max-sm:w-full" aria-label="Show">
          <option value="all">All packets</option>
          <option value="blocked">Blocked</option>
          <option value="allowed">Allowed</option>
        </select>
        <SearchBox v-model="query" placeholder="address, port, rule, or interface" />
        <ErrorLine v-if="error">{{ error }}</ErrorLine>
      </div>

      <!-- On a phone an entry is three lines: when and what; the packet;
           the links it crossed. The row's ::before and ::after break them. -->
      <table class="table table-flow">
        <thead>
          <tr>
            <th>Time</th>
            <th>Action</th>
            <th>Matched</th>
            <th>In</th>
            <th>Out</th>
            <th>Protocol</th>
            <th>Source</th>
            <th>Destination</th>
            <th>Info</th>
            <th v-if="canExplainLogs"></th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!rows.length">
            <td :colspan="canExplainLogs ? 10 : 9" class="text-ink-muted">{{ empty }}</td>
          </tr>
          <tr
            v-for="e in rows"
            :key="e.seq"
            v-memo="[e, access, canExplainLogs, explainFrom]"
            class="max-sm:before:order-4 max-sm:before:basis-full max-sm:before:content-[''] max-sm:after:order-8 max-sm:after:basis-full max-sm:after:content-['']"
          >
            <td class="when max-sm:order-1">
              {{ formatWhen(e.time) }}
            </td>
            <td class="max-sm:order-2">
              <span class="badge" :class="actionTone(e.action ?? '')">{{
                e.action || 'unknown'
              }}</span>
            </td>
            <td class="max-sm:order-3">
              <span class="badge">{{ label(e) }}</span>
            </td>
            <td
              class="font-mono text-code max-sm:order-9 max-sm:text-ink-muted max-sm:before:content-['in_']"
            >
              {{ e.in }}
            </td>
            <td
              class="font-mono text-code max-sm:order-10 max-sm:text-ink-muted max-sm:before:content-['out_']"
            >
              {{ e.out }}
            </td>
            <td class="font-mono text-code max-sm:order-5">{{ e.proto }}</td>
            <td class="font-mono text-code max-sm:order-6">{{ endpoint(e.src, e.srcPort) }}</td>
            <td
              class="font-mono text-code max-sm:order-7 max-sm:before:mr-2 max-sm:before:content-['→']"
            >
              {{ endpoint(e.dst, e.dstPort) }}
            </td>
            <td class="font-mono text-code text-ink-muted max-sm:order-11">{{ fwlogInfo(e) }}</td>
            <td v-if="canExplainLogs" class="actions max-sm:order-12">
              <button
                v-if="canExplainRow(e)"
                type="button"
                class="link-action"
                data-explain-log
                @click="openExplain(e)"
              >
                Why was this blocked
              </button>
            </td>
          </tr>
        </tbody>
      </table>
      <LoadMore
        :more="log.more.value"
        :busy="log.readingMore.value"
        :rows="rows.length"
        :searched-to="log.searchedTo.value"
        @load="log.loadMore()"
      />
    </SectionCard>

    <ExplainDialog
      v-if="explaining"
      v-model:open="explainOpen"
      kind="log"
      :target="explainTarget"
      :log="explainLog"
    >
      <template v-if="explainEntry" #facts>
        <p class="font-mono text-code break-words" data-log-fact>
          {{ explainEntry.action || 'unknown' }} · {{ label(explainEntry) }} ·
          {{ explainEntry.proto }} {{ endpoint(explainEntry.src, explainEntry.srcPort) }} →
          {{ endpoint(explainEntry.dst, explainEntry.dstPort) }}
        </p>
        <p class="text-sm text-ink-muted">
          {{ formatWhen(explainEntry.time) }}
          <template v-if="explainEntry.in"> · in {{ explainEntry.in }}</template>
          <template v-if="explainEntry.out"> · out {{ explainEntry.out }}</template>
          <template v-if="fwlogInfo(explainEntry)"> · {{ fwlogInfo(explainEntry) }}</template>
        </p>
      </template>
    </ExplainDialog>
  </div>
</template>
