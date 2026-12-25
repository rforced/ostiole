<script setup lang="ts">
import type { PropType } from 'vue'
import { computed, onBeforeUnmount, ref, watch } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import AppNotice from '@/components/AppNotice.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import SectionCard from '@/components/SectionCard.vue'
import { ApiError, api } from '@/lib/api'
import { errorMessage } from '@/lib/async'
import { formatCount } from '@/lib/format'
import { SOURCE_LABEL, analysisFailure, analysisRefusal } from '@/lib/logAnalysis'
import { refLabel, useRefLink } from '@/lib/refLink'
import type { Analysis, LogAnalysisOutgoing, LogAnalysisStale } from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'

const props = defineProps({
  analysis: { type: Object as PropType<Analysis>, required: true },
})
const emit = defineEmits<{ analysed: [analysis: Analysis] }>()

const WAIT_SHOWN = 10

const auth = useAuthStore()
const ai = useAiStore()
const linkOf = useRefLink()

const preview = ref<LogAnalysisOutgoing | null>(null)
const previewBusy = ref(false)
const previewError = ref('')
const stale = ref(false)
const running = ref(false)
const stopped = ref(false)
const problem = ref('')
const elapsed = ref(0)
let controller: AbortController | null = null
let previewController: AbortController | null = null
let ticker = 0

const aiResult = computed(() => props.analysis.ai ?? null)
const written = computed(() => (aiResult.value?.state === 'ok' ? aiResult.value : null))
const failure = computed(() =>
  aiResult.value?.state === 'failed' ? analysisFailure(aiResult.value.reason ?? '') : '',
)
const host = computed(() => ai.settings?.host ?? '')
const canRun = computed(() => !auth.readOnly && ai.logAnalysisReady && written.value === null)
const showOffNotice = computed(
  () => !auth.readOnly && ai.settings !== null && !ai.logAnalysisReady && written.value === null,
)
const offHeadline = computed(() =>
  ai.ready && !ai.logAnalysisReady
    ? 'AI log analysis is turned off.'
    : 'The AI assistant is turned off or not set up.',
)

const recommendations = computed(() =>
  (written.value?.recommendations ?? []).map((r) => ({
    text: r.text,
    kind: r.kind ?? '',
    ref: r.ref ?? '',
    label: r.kind && r.ref ? refLabel(r.kind, r.ref) : '',
    to: r.kind && r.ref ? linkOf(r.kind, r.ref) : null,
  })),
)

const usageLine = computed(() => {
  const w = written.value
  if (!w) return ''
  const model = w.model || 'Model'
  if (!w.usage || (w.usage.in === 0 && w.usage.out === 0)) return `${model}.`
  return `${model}: ${formatCount(w.usage.in)} tokens in, ${formatCount(w.usage.out)} out.`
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

function resetState() {
  controller?.abort()
  previewController?.abort()
  controller = null
  previewController = null
  stopTicker()
  preview.value = null
  previewBusy.value = false
  previewError.value = ''
  stale.value = false
  running.value = false
  stopped.value = false
  problem.value = ''
}

watch(() => props.analysis.id, resetState)
onBeforeUnmount(resetState)

async function loadPreview() {
  if (previewBusy.value || running.value || !canRun.value) return
  previewController?.abort()
  const mine = new AbortController()
  previewController = mine
  previewBusy.value = true
  previewError.value = ''
  problem.value = ''
  stale.value = false
  try {
    preview.value = await api.logAnalysis.outgoing(props.analysis.id, mine.signal)
  } catch (e) {
    if (!mine.signal.aborted) {
      previewError.value = e instanceof ApiError ? analysisRefusal(e) : errorMessage(e)
    }
  } finally {
    if (previewController === mine) {
      previewController = null
      previewBusy.value = false
    }
  }
}

async function runAi() {
  if (running.value || !canRun.value) return
  const mine = new AbortController()
  controller = mine
  running.value = true
  stopped.value = false
  previewError.value = ''
  problem.value = ''
  stale.value = false
  startTicker()
  try {
    const next = await api.logAnalysis.analyse(props.analysis.id, preview.value?.hash, mine.signal)
    if (controller === mine) {
      stopped.value = false
      preview.value = null
      emit('analysed', next)
    }
  } catch (e) {
    if (mine.signal.aborted) return
    if (e instanceof ApiError && e.status === 409 && e.code === 'stale_preview') {
      preview.value = (e.body as LogAnalysisStale).preview
      stale.value = true
    } else {
      problem.value = e instanceof ApiError ? analysisRefusal(e) : errorMessage(e)
    }
  } finally {
    if (controller === mine) {
      stopTicker()
      running.value = false
      controller = null
    }
  }
}

function hidePreview() {
  preview.value = null
  stale.value = false
}

function stop() {
  stopped.value = true
  controller?.abort()
}
</script>

<template>
  <SectionCard title="AI Report">
    <div class="space-y-4">
      <AppNotice v-if="showOffNotice" kind="info" data-ai-off-notice>
        {{ offHeadline }}
        <template v-if="auth.isAdmin">
          Turn it on under
          <RouterLink to="/system/general" class="link">System › General</RouterLink>.
        </template>
        <template v-else>An administrator can turn it on under System › General.</template>
      </AppNotice>

      <p v-if="failure" role="status" class="text-sm text-ink-muted" data-ai-failed>
        {{ failure }} Ostiole's figures below are complete without it.
      </p>

      <div v-if="canRun" class="space-y-2">
        <p class="text-sm text-ink-muted">
          Sends aggregated log metrics, bounded samples, and matched device names<template
            v-if="host"
          >
            to {{ host }}</template
          >.
        </p>
        <div class="flex flex-wrap items-center gap-2">
          <ActionButton
            kind="link"
            label="Show what will be sent"
            busy-label="Reading…"
            :busy="previewBusy"
            :disabled="running"
            @click="loadPreview"
          />
          <button v-if="preview" type="button" class="link-action" @click="hidePreview">
            Hide it
          </button>
          <div class="ml-auto flex items-center gap-2">
            <button v-if="running" type="button" class="btn-secondary" @click="stop">Stop</button>
            <ActionButton
              kind="primary"
              :label="failure ? 'Try again' : 'Analyse with AI'"
              busy-label="Analysing…"
              :busy="running"
              :disabled="previewBusy"
              @click="runAi"
            />
          </div>
        </div>
        <ErrorLine v-if="previewError">{{ previewError }}</ErrorLine>
        <AppNotice v-if="stale" kind="info" role="status">
          What would be sent changed since you read it. Read the new text, then try again.
        </AppNotice>
        <template v-if="preview">
          <p class="text-xs text-ink-muted">System message</p>
          <pre
            id="log-analysis-sent-system"
            class="max-h-48 overflow-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-code break-words whitespace-pre-wrap"
            >{{ preview.system }}</pre>
          <p class="text-xs text-ink-muted">Analysis digest</p>
          <pre
            id="log-analysis-sent-user"
            class="max-h-72 overflow-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-code break-words whitespace-pre-wrap"
            >{{ preview.user }}</pre>
          <p v-if="preview.truncated" class="text-sm text-ink-muted">
            Part of what will be sent is cut to fit, so the model sees only the rest.
          </p>
        </template>
      </div>

      <p v-if="running && elapsed >= WAIT_SHOWN" class="text-sm text-ink-muted">
        Waiting for {{ host || 'the endpoint' }}, {{ clock }}. A slow model can take several
        minutes.
      </p>
      <AppNotice v-if="stopped && !running" kind="info" role="status">
        Stopped. The endpoint may still finish this request and bill it.
      </AppNotice>
      <ErrorLine v-if="problem">{{ problem }}</ErrorLine>

      <template v-if="written">
        <section
          aria-label="From the Model"
          class="space-y-4 rounded-lg border border-line p-4"
          data-model-box
        >
          <div class="space-y-1">
            <h3 class="group-title">From the Model</h3>
            <p class="text-sm text-ink-muted">
              Model analysis and recommendations, not verified by Ostiole.
            </p>
          </div>

          <p class="whitespace-pre-line">{{ written.summary }}</p>

          <div v-if="(written.anomalies ?? []).length" class="space-y-2">
            <h4 class="text-sm font-medium">Anomalies</h4>
            <ul class="space-y-2.5">
              <li
                v-for="(item, idx) in written.anomalies"
                :key="idx"
                class="space-y-1"
                data-model-anomaly
              >
                <div class="flex flex-wrap items-center gap-2">
                  <span class="badge shrink-0">{{ SOURCE_LABEL[item.source] ?? item.source }}</span>
                  <span class="font-medium">{{ item.title }}</span>
                </div>
                <p class="text-sm break-words">{{ item.detail }}</p>
                <p v-if="item.evidence" class="font-mono text-code break-words text-ink-muted">
                  {{ item.evidence }}
                </p>
              </li>
            </ul>
          </div>

          <div v-if="(written.trafficSummary ?? []).length" class="space-y-1">
            <h4 class="text-sm font-medium">Traffic summary</h4>
            <ul class="list-disc space-y-0.5 pl-5 text-sm">
              <li v-for="(line, idx) in written.trafficSummary" :key="idx">{{ line }}</li>
            </ul>
          </div>

          <div v-if="recommendations.length" class="space-y-1.5 border-t border-line pt-3">
            <h4 class="text-sm font-medium">Recommendations</h4>
            <ul class="space-y-1.5 text-sm">
              <li v-for="(rec, idx) in recommendations" :key="idx" data-model-rec>
                <span v-if="rec.label">
                  <RouterLink v-if="rec.to" :to="rec.to" class="link">{{ rec.label }}</RouterLink>
                  <span v-else class="text-ink-muted" data-unlinked>{{ rec.label }}</span>
                  {{ ': ' }}
                </span>
                {{ rec.text }}
              </li>
            </ul>
          </div>

          <div v-if="(written.caveats ?? []).length" class="space-y-1">
            <h4 class="text-sm font-medium">Caveats</h4>
            <ul class="list-disc space-y-0.5 pl-5 text-sm">
              <li v-for="(c, idx) in written.caveats" :key="idx">{{ c }}</li>
            </ul>
          </div>
        </section>

        <p v-if="written.truncated" class="text-sm text-ink-muted">
          Part of what was sent was cut to fit, so the model did not see all of it.
        </p>
        <p v-if="written.cut" class="text-sm text-ink-muted">
          Some of the model's text was cut to fit.
        </p>
        <p v-if="usageLine" class="text-xs text-ink-muted">{{ usageLine }}</p>
      </template>
    </div>
  </SectionCard>
</template>
