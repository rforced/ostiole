<script setup lang="ts">
import type { PropType } from 'vue'
import { computed, watch } from 'vue'

import AppDialog from '@/components/AppDialog.vue'
import { describeEndpoint } from '@/lib/endpoint'
import { someOf } from '@/lib/lists'
import { tierLabel } from '@/lib/tiers'
import { useAiStore } from '@/stores/ai'
import { useAiExplainStore, type ExplainKind, type ExplainLogTarget } from '@/stores/aiExplain'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import ExplainPanel from '@/views/firewall/ai/ExplainPanel.vue'

/**
 * Explains one rule, one alias or the system rules with the assistant. Above
 * the panel it states the item as the draft holds it, so what the model says
 * is read next to what is so.
 */
const props = defineProps({
  kind: { type: String as PropType<ExplainKind>, required: true },
  /** The rule's id or the alias's name; empty for the system rules. */
  target: { type: String, default: '' },
  /** The firewall log entry to explain when kind is 'log'. */
  log: { type: Object as PropType<ExplainLogTarget | null>, default: null },
})
const open = defineModel('open', { type: Boolean, default: false })

const auth = useAuthStore()
const ai = useAiStore()
const explain = useAiExplainStore()
const config = useConfigStore()

const title = computed(() => {
  switch (props.kind) {
    case 'rule':
      return auth.readOnly ? `Checks for Rule ${props.target}` : `Explain Rule ${props.target}`
    case 'alias':
      return `Explain Alias ${props.target}`
    case 'review':
      return 'Explain Rule Review'
    case 'log':
      return 'Why Was This Blocked'
    default:
      return 'Explain System Rules'
  }
})

const description = computed(() => {
  if (auth.readOnly && props.kind === 'rule')
    return 'What Ostiole checked for this rule. Nothing changes.'
  if (auth.readOnly && props.kind === 'log') {
    return 'What Ostiole checked for this logged packet. Nothing changes.'
  }
  switch (props.kind) {
    case 'system':
      return 'The system rules the draft would make, for every zone. Nothing in the draft changes.'
    case 'review':
      return 'The findings Ostiole found in the draft. Nothing in the draft changes.'
    case 'log':
      return 'The model explains this logged packet against the running configuration. Nothing changes.'
    default:
      return 'The model explains it in plain words. Nothing in the draft changes.'
  }
})

/** The item as the draft holds it: its line, and what else is set on it. */
const fact = computed(() => {
  if (props.kind === 'rule') {
    const r = config.rules.find((x) => x.id === props.target)
    if (!r) return null
    const from = describeEndpoint(r.source, true)
    const to = describeEndpoint(r.destination, true, r.destZone)
    const l = r.limit
    const extras = [
      r.enabled ? '' : 'switched off',
      r.schedule ? `schedule ${r.schedule}` : '',
      l
        ? `limit ${l.rate} per ${l.unit || 'second'}${l.burst ? `, burst ${l.burst}` : ''}${l.perSource ? ', per source' : ''}`
        : '',
      r.gateway ? `routed through ${r.gateway}` : '',
      r.priority ? `priority ${tierLabel(r.priority)}` : '',
      r.log ? 'logged' : '',
    ].filter(Boolean)
    return {
      line: `${r.action} ${r.protocol} from ${from} to ${to} in ${r.zone}`,
      extras: extras.join(', '),
      detail: r.description ?? '',
    }
  }
  if (props.kind === 'alias') {
    const a = config.aliases.find((x) => x.name === props.target)
    if (!a) return null
    return {
      line: `${a.name} · ${a.type} · ${someOf(a.entries ?? [], 4) || 'no entries'}`,
      extras: '',
      detail: a.description ?? '',
    }
  }
  return null
})

/** The endpoint it names is read each time it opens, since an admin may have moved it since. */
watch(
  open,
  async (now, was) => {
    if (was && !now && props.kind === 'log') explain.resetLog()
    if (!now || auth.readOnly) return
    try {
      await ai.loadSettings()
    } catch {
      /* the host already shown stands */
    }
  },
  { immediate: true },
)
</script>

<template>
  <AppDialog v-model:open="open" :title="title" :description="description">
    <!-- A link in the answer takes the person to the item, so the dialog steps aside. -->
    <ExplainPanel :kind="kind" :target="target" :log="log" :active="open" @navigate="open = false">
      <template v-if="fact || $slots.facts" #facts>
        <template v-if="fact">
          <p class="font-mono text-code break-words">{{ fact.line }}</p>
          <p v-if="fact.extras" class="text-sm">{{ fact.extras }}</p>
          <p v-if="fact.detail" class="text-sm text-ink-muted">{{ fact.detail }}</p>
        </template>
        <slot name="facts" />
      </template>
    </ExplainPanel>
  </AppDialog>
</template>
