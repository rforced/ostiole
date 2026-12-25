<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { PropType } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import AppNotice from '@/components/AppNotice.vue'
import ChangeList from '@/components/ChangeList.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import { useAsync } from '@/lib/async'
import type { RestoreResponse } from '@/lib/types.gen'
import { formatWhen } from '@/lib/format'
import { useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'
import { useConfirmStore } from '@/stores/confirm'

/**
 * What a backup holds and what restoring it would change. It is the same
 * panel whether the backup came from a file or out of the bucket, and
 * nothing it shows has been applied.
 */
const props = defineProps({
  pending: { type: Object as PropType<RestoreResponse>, required: true },
  /** Where the backup came from, so its AI assistant settings can be restored from it. */
  aiSource: {
    type: Object as PropType<
      { file: File; passphrase?: string } | { remote: string; passphrase?: string } | null
    >,
    default: null,
  },
})
const emit = defineEmits<{ load: []; cancel: []; release: [] }>()

const auth = useAuthStore()
const ai = useAiStore()
const confirm = useConfirmStore()
const restored = ref(false)

watch(
  () => props.pending,
  () => {
    restored.value = false
    restoreAi.error.value = ''
  },
)

const restoreAi = useAsync(async () => {
  if (!props.aiSource) return
  await ai.loadSettings()
  if ((ai.settings?.endpoint || ai.settings?.damaged) && !(await confirm.ask(overwrite()))) return
  await ai.restore(props.aiSource)
  restored.value = true
  emit('release')
})

const heldAi = computed(() => props.pending.summary.ai)
const blankedLines = computed(() =>
  (props.pending.summary.blanked ?? []).map((path) => ({
    path,
    kind: 'removed',
  })),
)

const cronsOff = computed(() =>
  (props.pending.summary.blanked ?? []).some(
    (p) => p.startsWith('crons[') && p.endsWith('].enabled'),
  ),
)

// The backup's passphrase is kept by the parent only while the settings can still be restored.
const canRestoreAi = computed(
  () => !!heldAi.value && !heldAi.value.invalid && auth.isAdmin && !auth.readOnly,
)
watch(
  [() => props.pending, canRestoreAi],
  () => {
    if (!canRestoreAi.value) emit('release')
  },
  { immediate: true },
)

function overwrite() {
  const now = ai.settings?.keySet === true
  const there = heldAi.value?.keySet === true
  let key = ''
  if (now) {
    key = there
      ? 'The key saved now is replaced by the one in this backup.'
      : 'The key saved now is removed, because this backup holds none.'
  } else if (there) {
    key = "This backup's key is saved."
  }
  const unreadable = !ai.settings?.endpoint
  return {
    question: 'Replace the AI assistant settings?',
    description: [
      unreadable ? 'The settings file could not be read. This restore replaces it.' : '',
      key,
      unreadable ? '' : `The endpoint and model are replaced${key ? ' too' : ''}.`,
      `The assistant turns ${heldAi.value?.enabled ? 'on' : 'off'}.`,
      switchWords(),
    ]
      .filter(Boolean)
      .join(' '),
    confirmLabel: 'Restore',
  }
}
function joinWords(items: string[]) {
  if (items.length <= 1) return items[0] ?? ''
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`
}
/** The switches a backup holds, which take effect only while the assistant is on. */
function switchWords() {
  const items: string[] = []
  if (heldAi.value?.report) items.push('status report summaries')
  if (heldAi.value?.sendLogs) items.push('sending firewall log lines')
  if (heldAi.value?.logAnalysis) items.push('log analysis')
  if (!items.length) return ''
  const joined = joinWords(items)
  if (heldAi.value?.enabled) {
    const verb = items.length === 1 && !heldAi.value.report ? 'turns' : 'turn'
    return `${joined.charAt(0).toUpperCase()}${joined.slice(1)} ${verb} on with it.`
  }
  return items.length === 1
    ? `The ${joined} switch is restored on and takes effect only while the assistant is on.`
    : `The ${joined} switches are restored on and take effect only while the assistant is on.`
}
const heldLine = computed(() => {
  const held = heldAi.value
  if (!held || held.invalid) return ''
  const model = held.model ? `, ${held.model}` : ''
  const at = held.host ? `${held.model ? ' at' : ','} ${held.host}` : ''
  const items: string[] = []
  if (held.report) items.push('status report summaries')
  if (held.sendLogs) items.push('firewall log lines')
  if (held.logAnalysis) items.push('log analysis')
  const joined = joinWords(items)
  const switches = !items.length
    ? ''
    : held.enabled
      ? `, with ${joined} on`
      : items.length === 1
        ? `, with the ${joined} switch on, which takes effect only while the assistant is on`
        : `, with the ${joined} switches on, which take effect only while the assistant is on`
  return `${held.enabled ? 'on' : 'off'}${model}${at}, ${held.keySet ? 'with a key' : 'without a key'}${switches}`
})

/** "1 rule" or "3 rules"; pass the plural where an -s will not do. */
function count(n: number, one: string, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`
}
</script>

<template>
  <AppNotice>
    <p>
      Backup of
      <span class="font-mono">{{ pending.summary.hostname || 'an unnamed router' }}</span>
      taken {{ formatWhen(pending.summary.createdAt) }}
      <template v-if="pending.summary.ostiole"> by Ostiole {{ pending.summary.ostiole }}</template
      >.
      <template v-if="pending.summary.note">“{{ pending.summary.note }}”</template>
    </p>
    <p>
      {{ count(pending.summary.zones, 'zone') }},
      {{ count(pending.summary.interfaces, 'interface') }},
      {{ count(pending.summary.rules, 'rule') }},
      {{ count(pending.summary.aliases, 'alias', 'aliases') }},
      {{ count(pending.summary.gateways, 'gateway') }}.
      <template v-if="pending.summary.users">
        Also {{ count(pending.summary.users, 'account') }}, which only
        <span class="font-mono">ostiole restore --with-users</span> restores.
      </template>
    </p>
    <div v-if="pending.summary.redacted && blankedLines.length">
      <p class="mb-1">
        Secrets were left out of this backup. Fill these in again before you apply the draft:
      </p>
      <ChangeList :changes="blankedLines" bare :limit="12" />
      <p v-if="cronsOff" class="mt-1">
        Cron jobs that need them are turned off until you turn them back on.
      </p>
    </div>
    <p v-else-if="pending.summary.redacted">
      Secrets were left out of this backup. The draft needs them before it applies.
    </p>
    <template v-if="heldAi && !auth.readOnly">
      <p v-if="heldAi.invalid">The AI assistant settings in this backup cannot be read.</p>
      <p v-else-if="!auth.isAdmin">
        This backup also holds AI assistant settings that an admin can restore.
      </p>
      <div v-else class="space-y-1">
        <p>This backup also holds AI assistant settings: {{ heldLine }}.</p>
        <p v-if="restored" role="status" class="text-ok">AI assistant settings restored.</p>
        <template v-else-if="aiSource">
          <ErrorLine v-if="restoreAi.error.value">{{ restoreAi.error.value }}</ErrorLine>
          <ActionButton
            label="Restore AI assistant settings"
            busy-label="Restoring…"
            :busy="restoreAi.busy.value"
            @click="restoreAi.run"
          />
          <p class="text-sm text-ink-muted">
            Saves at once, turned {{ heldAi.enabled ? 'on' : 'off' }}, and is not part of the draft.
          </p>
        </template>
      </div>
    </template>
    <div>
      <p class="mb-1 font-medium">What it would change:</p>
      <ChangeList
        :changes="pending.changes ?? []"
        :limit="12"
        empty-label="Nothing: this backup matches the saved configuration."
      />
    </div>
    <div class="flex justify-end gap-2 pt-2">
      <button type="button" class="btn-secondary" @click="$emit('cancel')">Cancel</button>
      <button type="button" class="btn-primary" @click="$emit('load')">Load into draft</button>
    </div>
  </AppNotice>
</template>
