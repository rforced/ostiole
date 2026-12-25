<script setup lang="ts">
import type { PropType } from 'vue'
import { computed, onBeforeUnmount, ref, watch } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import AppDialog from '@/components/AppDialog.vue'
import AppNotice from '@/components/AppNotice.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import { ApiError, api } from '@/lib/api'
import { errorMessage, useAsync } from '@/lib/async'
import { formatWhen } from '@/lib/format'
import {
  LEVELS,
  attentionOf,
  type ReportOutgoing,
  type ReportStale,
  type StatusReport,
} from '@/lib/report'
import { summaryFailure, summaryRefusal, useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'

/**
 * A status report in its full view: what needs attention, then every
 * section. Everything in it is shown as text. Where the assistant is on and
 * summaries are switched on, an operator can ask the model for a summary,
 * after reading the exact text that would be sent.
 */
const props = defineProps({
  /** The report to show, as the router sent it. */
  report: { type: Object as PropType<StatusReport | null>, default: null },
})
const open = defineModel('open', { type: Boolean, default: false })
const emit = defineEmits<{ summarised: [report: StatusReport] }>()

/** A slow model is waited for; the line that says so shows after this many seconds. */
const WAIT_SHOWN = 10

const auth = useAuthStore()
const ai = useAiStore()

const shown = ref<StatusReport | null>(props.report)
const sent = ref<ReportOutgoing | null>(null)
const stale = ref(false)
const summarising = ref(false)
const stopped = ref(false)
const problem = ref('')
const elapsed = ref(0)
let controller: AbortController | null = null
let ticker = 0

const summary = computed(() => shown.value?.summary ?? null)
const written = computed(() => (summary.value?.state === 'ok' ? summary.value : null))
const failure = computed(() =>
  summary.value?.state === 'failed' ? summaryFailure(summary.value.reason ?? '') : '',
)
// A summary whose prose was all dropped has nothing to label, and its picks carry their own line.
const prose = computed(
  () => written.value !== null && !!(written.value.headline || written.value.text),
)
const writtenBy = computed(() =>
  written.value?.model
    ? `Model summary (${written.value.model}). Ostiole's figures are below.`
    : "Model summary. Ostiole's figures are below.",
)
const attention = computed(() => (shown.value ? attentionOf(shown.value) : []))
const sections = computed(() => shown.value?.sections ?? [])
const host = computed(() => ai.settings?.host ?? '')

// A viewer cannot ask, and nothing here asks unless the router says summaries are in effect.
const canSummarise = computed(() => !auth.readOnly && ai.reportReady && written.value === null)

const description = computed(() => {
  const r = shown.value
  if (!r) return ''
  const by = r.by ? `, run by ${r.by}` : ''
  const router = r.router ? `${r.router}: ` : ''
  return `${router}${formatWhen(r.from)} to ${formatWhen(r.to)}. Built ${formatWhen(r.at)}${by}.`
})

function stopTicker() {
  window.clearInterval(ticker)
  ticker = 0
}

function startTicker() {
  const began = Date.now()
  elapsed.value = 0
  stopTicker()
  ticker = window.setInterval(() => {
    elapsed.value = Math.floor((Date.now() - began) / 1000)
  }, 1000)
}

const clock = computed(() => {
  const m = Math.floor(elapsed.value / 60)
  return `${m}:${String(elapsed.value % 60).padStart(2, '0')}`
})

onBeforeUnmount(() => {
  stopTicker()
  controller?.abort()
})

function forget() {
  sent.value = null
  stale.value = false
  stopped.value = false
  problem.value = ''
}

watch(
  () => props.report,
  (r) => {
    shown.value = r
    forget()
  },
)

/** The settings are read each time it opens, since an admin may have switched summaries since. */
async function readSettings() {
  try {
    await ai.loadSettings()
  } catch {
    /* summaries are simply not offered */
  }
}

watch(open, (now) => {
  if (now) {
    if (!auth.readOnly) void readSettings()
    return
  }
  controller?.abort()
  forget()
})

const showSent = useAsync(async () => {
  const r = shown.value
  if (!r) return
  stale.value = false
  sent.value = await api.reports.outgoing(r.id)
})

async function summarise() {
  const r = shown.value
  if (!r || summarising.value) return
  const mine = new AbortController()
  controller = mine
  summarising.value = true
  stopped.value = false
  problem.value = ''
  stale.value = false
  startTicker()
  try {
    const next = await api.reports.summarise(r.id, sent.value?.hash, mine.signal)
    shown.value = next
    sent.value = null
    emit('summarised', next)
  } catch (e) {
    if (mine.signal.aborted) return
    if (e instanceof ApiError && e.status === 409 && e.code === 'stale_preview') {
      sent.value = (e.body as ReportStale).preview
      stale.value = true
    } else {
      problem.value = e instanceof ApiError ? summaryRefusal(e) : errorMessage(e)
    }
  } finally {
    stopTicker()
    summarising.value = false
    if (controller === mine) controller = null
  }
}

/** Ends the request and keeps the dialog, so the summary can be asked for again. */
function stop() {
  stopped.value = true
  controller?.abort()
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    title="Status Report"
    :description="description"
    :read-only="false"
  >
    <div v-if="shown" class="space-y-4">
      <div class="flex flex-wrap items-center gap-2">
        <p class="font-medium">{{ shown.title }}</p>
        <span class="badge" :class="LEVELS[shown.level].tone">{{ LEVELS[shown.level].word }}</span>
      </div>

      <section v-if="written && prose" aria-label="AI Summary" class="space-y-1.5" data-summary>
        <h3 class="group-title">AI Summary</h3>
        <p class="text-sm text-ink-muted">{{ writtenBy }}</p>
        <p v-if="written.headline" class="font-medium">{{ written.headline }}</p>
        <p v-if="written.text" class="whitespace-pre-line">{{ written.text }}</p>
      </section>
      <p v-else-if="failure" role="status" class="text-sm text-ink-muted" data-summary-failed>
        {{ failure }} The report below is complete without it.
      </p>

      <section v-if="attention.length" aria-label="Needs Attention" class="space-y-1.5">
        <h3 class="group-title">Needs Attention</h3>
        <ul class="space-y-2">
          <li v-for="a in attention" :key="a.item.id" :data-item="a.item.id">
            <div class="flex items-start gap-2">
              <span class="badge shrink-0" :class="LEVELS[a.item.level].tone">
                {{ LEVELS[a.item.level].word }}
              </span>
              <p class="min-w-0 break-words">{{ a.item.text }}</p>
            </div>
            <p v-if="a.item.detail" class="pl-2 text-sm break-words text-ink-muted">
              {{ a.item.detail }}
            </p>
            <p v-if="a.why" class="text-sm break-words text-ink-muted">
              The model says: {{ a.why }}
            </p>
          </li>
        </ul>
      </section>

      <section
        v-for="s in sections"
        :key="s.id"
        :aria-label="s.title"
        class="space-y-1.5"
        :data-section="s.id"
      >
        <h3 class="group-title flex items-center gap-2">
          {{ s.title }}
          <span class="badge" :class="LEVELS[s.level].tone">{{ LEVELS[s.level].word }}</span>
        </h3>
        <p v-if="!(s.items ?? []).length" class="text-ink-muted">Nothing to report.</p>
        <ul v-else class="space-y-1.5">
          <li v-for="i in s.items" :key="i.id" :data-item="i.id">
            <div class="flex items-start gap-2">
              <span class="badge shrink-0" :class="LEVELS[i.level].tone">
                {{ LEVELS[i.level].word }}
              </span>
              <p class="min-w-0 break-words">{{ i.text }}</p>
            </div>
            <p v-if="i.detail" class="pl-2 text-sm break-words text-ink-muted">{{ i.detail }}</p>
          </li>
          <li v-if="s.more" class="text-ink-muted">and {{ s.more }} more</li>
        </ul>
      </section>

      <div v-if="canSummarise" class="space-y-2">
        <div class="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
          <p class="text-sm text-ink-muted">
            Sends report data<template v-if="host"> to {{ host }}</template
            >.
          </p>
          <div class="flex items-center gap-3">
            <ActionButton
              kind="link"
              label="Show what will be sent"
              busy-label="Reading…"
              :busy="showSent.busy.value"
              :disabled="summarising"
              @click="showSent.run"
            />
            <button v-if="sent" type="button" class="link-action" @click="sent = null">
              Hide it
            </button>
          </div>
        </div>
        <ErrorLine v-if="showSent.error.value">{{ showSent.error.value }}</ErrorLine>
        <AppNotice v-if="stale" kind="info" role="status">
          What would be sent changed since you read it. Read the new text, then try again.
        </AppNotice>
        <template v-if="sent">
          <p class="text-xs text-ink-muted">System message</p>
          <pre
            id="report-sent-system"
            class="max-h-48 overflow-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-code break-words whitespace-pre-wrap"
            >{{ sent.system }}</pre>
          <p class="text-xs text-ink-muted">Report data</p>
          <pre
            id="report-sent-user"
            class="max-h-72 overflow-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-code break-words whitespace-pre-wrap"
            >{{ sent.user }}</pre>
        </template>
      </div>
      <p v-if="summarising && elapsed >= WAIT_SHOWN" class="text-sm text-ink-muted">
        Waiting for {{ host || 'the endpoint' }}, {{ clock }}. A slow model can take several
        minutes.
      </p>
      <AppNotice v-if="stopped && !summarising" kind="info" role="status">
        Stopped. The endpoint may still finish this request and bill it.
      </AppNotice>
      <ErrorLine v-if="problem">{{ problem }}</ErrorLine>
    </div>

    <template #footer>
      <button v-if="summarising" type="button" class="btn-secondary" @click="stop">Stop</button>
      <button v-else type="button" class="btn-secondary" @click="open = false">Close</button>
      <ActionButton
        v-if="canSummarise"
        kind="primary"
        :label="failure ? 'Try again' : 'Summarise with AI'"
        busy-label="Summarising…"
        :busy="summarising"
        :disabled="showSent.busy.value"
        @click="summarise"
      />
    </template>
  </AppDialog>
</template>
