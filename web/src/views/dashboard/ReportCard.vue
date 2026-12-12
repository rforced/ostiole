<script setup lang="ts">
import type { PropType } from 'vue'
import { computed, ref } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import SectionCard from '@/components/SectionCard.vue'
import { ApiError, api } from '@/lib/api'
import { useAsync } from '@/lib/async'
import { formatWhen } from '@/lib/format'
import {
  LEVELS,
  TRIGGERS,
  WINDOWS,
  type ReportEntry,
  type ReportWindow,
  type StatusReport,
} from '@/lib/report'
import ReportDialog from '@/views/dashboard/ReportDialog.vue'

/**
 * The status report: the last one the router kept, and a way to build a
 * new one. A report opens in its dialog from the answer that built it.
 */
const props = defineProps({
  /** The kept reports, newest first. */
  reports: { type: Array as PropType<ReportEntry[]>, default: () => [] },
  /** False until the first read of the list answers. */
  loaded: { type: Boolean, default: true },
})
const emit = defineEmits<{ changed: [] }>()

/** The rows the card has, with about the width each value takes. */
const READING = [
  ['Last report', 'w-48'],
  ['Built', 'w-36'],
]

const span = ref<ReportWindow>('24h')
const shown = ref<StatusReport | null>(null)
const open = ref(false)
const last = computed(() => props.reports[0])

const run = useAsync(async () => {
  view.error.value = ''
  shown.value = await api.reports.run(span.value)
  open.value = true
  emit('changed')
})

const view = useAsync(async (id: string) => {
  run.error.value = ''
  try {
    shown.value = await api.reports.get(id)
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) {
      emit('changed')
      throw new Error('That report is no longer kept.', { cause: e })
    }
    throw e
  }
  open.value = true
})

const error = computed(() => run.error.value || view.error.value)
</script>

<template>
  <SectionCard title="Status Report" :aria-busy="loaded ? undefined : 'true'">
    <template #actions>
      <select
        v-model="span"
        class="input w-40 max-sm:w-full"
        aria-label="Report window"
        :disabled="run.busy.value"
      >
        <option v-for="w in WINDOWS" :key="w.value" :value="w.value">{{ w.label }}</option>
      </select>
      <ActionButton
        label="Run report"
        busy-label="Running…"
        :busy="run.busy.value"
        @click="run.run"
      />
    </template>

    <template v-if="!loaded">
      <p class="sr-only">Reading…</p>
      <dl class="kv" aria-hidden="true" data-reading>
        <template v-for="[label, width] in READING" :key="label">
          <dt>{{ label }}</dt>
          <dd><span class="skeleton" :class="width"></span></dd>
        </template>
      </dl>
    </template>
    <dl v-else-if="last" class="kv">
      <dt>Last report</dt>
      <dd class="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span>{{ last.title }}</span>
        <span class="badge" :class="LEVELS[last.level].tone">{{ LEVELS[last.level].word }}</span>
        <ActionButton
          kind="link"
          label="View"
          busy-label="Reading…"
          :busy="view.busy.value"
          @click="view.run(last.id)"
        />
      </dd>
      <dt>Built</dt>
      <dd>
        {{ formatWhen(last.at) }}, {{ TRIGGERS[last.trigger]
        }}<template v-if="last.summarised">, with an AI summary</template>
      </dd>
    </dl>
    <p v-else class="text-ink-muted">No report since the router started.</p>
    <ErrorLine v-if="error" class="mt-2">{{ error }}</ErrorLine>

    <ReportDialog v-model:open="open" :report="shown" @summarised="emit('changed')" />
  </SectionCard>
</template>
