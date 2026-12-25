<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import ClearLogButton from '@/components/ClearLogButton.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import FormField from '@/components/FormField.vue'
import SectionCard from '@/components/SectionCard.vue'
import { ApiError, api } from '@/lib/api'
import { errorMessage, useAsync } from '@/lib/async'
import { formatCount, formatWhen } from '@/lib/format'
import {
  ANALYSIS_WINDOWS,
  SOURCE_LABEL,
  analysisRefusal,
  type AnalysisWindow,
} from '@/lib/logAnalysis'
import type { Analysis, AnalysisEntry, LogAnalysisSourceInfo } from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import AnalysisAiCard from '@/views/diagnostics/logAnalysis/AnalysisAiCard.vue'
import AnalysisDigest from '@/views/diagnostics/logAnalysis/AnalysisDigest.vue'

const auth = useAuthStore()
const ai = useAiStore()
const config = useConfigStore()

const windowChoice = ref<AnalysisWindow>('24h')
const sources = ref<LogAnalysisSourceInfo[]>([])
const inFiles = ref(false)
const chosen = ref<Record<string, boolean>>({})
const entries = ref<AnalysisEntry[]>([])
const current = ref<Analysis | null>(null)
const selectedId = ref('')
const pageError = ref('')
let runController: AbortController | null = null

const selectedSources = computed(() =>
  sources.value
    .filter((s) => s.available && s.enabled && chosen.value[s.source])
    .map((s) => s.source),
)

const showRecentRuns = computed(
  () =>
    entries.value.length > 1 ||
    (entries.value.length === 1 &&
      selectedId.value !== '' &&
      !entries.value.some((e) => e.id === selectedId.value)),
)

const showAiCard = computed(
  () =>
    current.value !== null &&
    (current.value.ai?.state === 'ok' ||
      (!auth.readOnly && (current.value.ai?.state === 'failed' || ai.settings !== null))),
)

function noteError(e: unknown) {
  pageError.value = e instanceof ApiError ? analysisRefusal(e) : errorMessage(e)
}

const initialLoad = useAsync(async () => {
  pageError.value = ''
  try {
    const [srcReply, list] = await Promise.all([api.logAnalysis.sources(), api.logAnalysis.list()])
    const srcList = srcReply.sources ?? []
    sources.value = srcList
    inFiles.value = srcReply.inFiles
    const nextChosen: Record<string, boolean> = {}
    for (const s of srcList) {
      nextChosen[s.source] = s.available && s.enabled
    }
    chosen.value = nextChosen
    entries.value = list ?? []
    if (entries.value.length > 0 && entries.value[0]) {
      selectedId.value = entries.value[0].id
      try {
        current.value = await api.logAnalysis.get(entries.value[0].id)
      } catch {
        current.value = null
      }
    }
  } catch (e) {
    noteError(e)
  }
})

const selectRun = useAsync(async (id: string, el?: HTMLSelectElement) => {
  if (!id) return
  pageError.value = ''
  try {
    const loaded = await api.logAnalysis.get(id)
    current.value = loaded
    selectedId.value = loaded.id
  } catch (e) {
    if (el) el.value = selectedId.value
    noteError(e)
  }
})

const running = useAsync(async () => {
  if (selectedSources.value.length === 0) return
  pageError.value = ''
  runController?.abort()
  const mine = new AbortController()
  runController = mine
  try {
    const res = await api.logAnalysis.run(
      {
        window: windowChoice.value,
        sources: selectedSources.value,
      },
      mine.signal,
    )
    if (runController !== mine) return
    current.value = res
    selectedId.value = res.id
    if (!auth.readOnly) {
      entries.value = (await api.logAnalysis.list()) ?? []
    }
  } catch (e) {
    if (!mine.signal.aborted) noteError(e)
  } finally {
    if (runController === mine) runController = null
  }
})

const clearRuns = useAsync(async () => {
  pageError.value = ''
  runController?.abort()
  runController = null
  try {
    await api.logAnalysis.clear()
    entries.value = []
    current.value = null
    selectedId.value = ''
  } catch (e) {
    noteError(e)
  }
})

function onAnalysed(next: Analysis) {
  current.value = next
  const row = entries.value.find((e) => e.id === next.id)
  if (row && next.ai?.state === 'ok') {
    row.analysed = true
  }
}

onMounted(() => {
  void initialLoad.run()
  // Viewers do not call /api/v1/ai/settings (operator-only).
  if (!auth.readOnly) {
    void ai.loadSettings().catch(() => {})
  }
  if (!config.draft) {
    void config.load().catch(() => {})
  }
})

onBeforeUnmount(() => {
  runController?.abort()
  runController = null
})

function entryLabel(e: AnalysisEntry): string {
  const aiTag = e.analysed ? ' · AI' : ''
  const srcs = (e.sources ?? []).map((s) => SOURCE_LABEL[s] ?? s).join(', ')
  return `${formatWhen(e.at)} (${e.window} · ${srcs}${aiTag})`
}
</script>

<template>
  <div class="space-y-5">
    <SectionCard
      title="Log Analysis"
      intro="Scans the firewall, reverse proxy WAF, and proxy request logs for anomalies, bursts, and cross-log patterns."
    >
      <template #actions>
        <ClearLogButton
          v-if="entries.length > 0"
          name="log analysis"
          description="Every kept log analysis in memory is dropped. The underlying logs are kept."
          :busy="clearRuns.busy.value"
          @confirm="clearRuns.run()"
        />
      </template>

      <div class="space-y-4">
        <div class="form-row">
          <FormField id="log-analysis-window" label="Window">
            <select
              id="log-analysis-window"
              v-model="windowChoice"
              class="input w-48 max-sm:w-full"
            >
              <option v-for="w in ANALYSIS_WINDOWS" :key="w.value" :value="w.value">
                {{ w.label }}
              </option>
            </select>
          </FormField>

          <FormField v-if="showRecentRuns" id="log-analysis-recent" label="Recent runs">
            <select
              id="log-analysis-recent"
              :value="selectedId"
              class="input min-w-64 max-sm:w-full"
              @change="
                selectRun.run(
                  ($event.target as HTMLSelectElement).value,
                  $event.target as HTMLSelectElement,
                )
              "
            >
              <option
                v-if="selectedId && !entries.some((e) => e.id === selectedId)"
                :value="selectedId"
                disabled
              >
                Current run (not kept)
              </option>
              <option v-for="e in entries" :key="e.id" :value="e.id">
                {{ entryLabel(e) }}
              </option>
            </select>
          </FormField>

          <ActionButton
            kind="primary"
            class="ml-auto max-sm:ml-0"
            label="Run analysis"
            busy-label="Analysing…"
            :busy="running.busy.value"
            :disabled="initialLoad.busy.value || selectedSources.length === 0"
            @click="running.run()"
          />
        </div>

        <fieldset v-if="sources.length" class="space-y-2">
          <legend class="group-title">Sources</legend>
          <div class="grid gap-2 sm:grid-cols-3">
            <label
              v-for="s in sources"
              :key="s.source"
              class="flex items-start gap-2.5 rounded-lg border border-line bg-surface-2 px-3 py-2 text-sm"
              :class="!s.available || !s.enabled ? 'opacity-65' : 'cursor-pointer'"
            >
              <input
                v-model="chosen[s.source]"
                type="checkbox"
                class="checkbox mt-0.5"
                :disabled="!s.available || !s.enabled"
                :data-source="s.source"
              />
              <span class="min-w-0 space-y-0.5">
                <span class="block font-medium">{{ SOURCE_LABEL[s.source] ?? s.source }}</span>
                <span v-if="!s.available || !s.enabled" class="block text-xs text-ink-muted">
                  {{ s.reason }}
                </span>
                <span v-else class="block text-xs text-ink-muted">
                  {{ formatCount(s.held) }} in memory<template v-if="inFiles"
                    >, plus log files</template
                  >
                </span>
              </span>
            </label>
          </div>
        </fieldset>

        <ErrorLine v-if="pageError">{{ pageError }}</ErrorLine>
      </div>
    </SectionCard>

    <template v-if="current">
      <AnalysisAiCard v-if="showAiCard" :analysis="current" @analysed="onAnalysed" />
      <AnalysisDigest :analysis="current" />
    </template>
    <p v-else-if="!initialLoad.busy.value" class="text-sm text-ink-muted">
      Pick a time window and press Run analysis to inspect recent logs.
    </p>
  </div>
</template>
