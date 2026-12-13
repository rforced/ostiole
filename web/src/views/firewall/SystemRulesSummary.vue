<script setup lang="ts">
import { ChevronDown, ChevronRight } from '@lucide/vue'
import { computed } from 'vue'
import type { PropType } from 'vue'

import type { SystemRule } from '@/lib/api'
import { actionTone } from '@/lib/badge'
import { formatCount } from '@/lib/format'

/** One row standing for a group of system rules, which opens or folds the group. */
const props = defineProps({
  rules: { type: Array as PropType<SystemRule[]>, required: true },
  place: { type: String as PropType<'before' | 'after'>, required: true },
  open: { type: Boolean, default: false },
  /** The group's packets summed, or an empty string when none of its rules keeps a count. */
  packets: { type: [Number, String] as PropType<number | ''>, default: '' },
  /** Offers Explain, which asks the assistant about the system rules of every zone. */
  canExplain: { type: Boolean, default: false },
})
defineEmits<{ toggle: []; explain: [] }>()

const ORDER = ['accept', 'drop', 'reject', 'redirect', 'continue']

const label = computed(() => {
  const n = props.rules.length
  return `${n} system ${n === 1 ? 'rule' : 'rules'} ${props.place} yours`
})

const actions = computed(() => {
  const counts = new Map<string, number>()
  for (const r of props.rules) counts.set(r.action, (counts.get(r.action) ?? 0) + 1)
  const rank = (a: string) => (ORDER.includes(a) ? ORDER.indexOf(a) : ORDER.length)
  return [...counts].sort(([a], [b]) => rank(a) - rank(b))
})
</script>

<template>
  <tr class="row-system" data-system-summary>
    <td colspan="7" class="max-sm:basis-full">
      <button
        type="button"
        class="inline-flex flex-wrap items-center gap-1.5 rounded text-left hover:text-ink focus-visible:ring-2 focus-visible:ring-accent focus-visible:outline-none max-sm:min-h-11"
        :aria-expanded="open"
        @click="$emit('toggle')"
      >
        <ChevronDown v-if="open" class="size-4 shrink-0" aria-hidden="true" />
        <ChevronRight v-else class="size-4 shrink-0" aria-hidden="true" />
        <span>{{ label }}</span>
        <!-- The space keeps the words apart in the button's text, which Vue
             would otherwise run together between elements. -->
        <template v-for="[action, n] in actions" :key="action">
          {{ ' '
          }}<span class="badge whitespace-nowrap" :class="actionTone(action)"
            >{{ action }} {{ n }}</span
          >
        </template>
      </button>
    </td>
    <td class="num font-mono text-code max-sm:hidden">
      {{ packets === '' ? '' : formatCount(packets) }}
    </td>
    <td
      class="actions max-sm:basis-full max-sm:text-left"
      :class="{ 'max-sm:hidden': !canExplain }"
    >
      <button
        v-if="canExplain"
        type="button"
        class="link-action"
        aria-label="Explain the system rules"
        @click="$emit('explain')"
      >
        Explain
      </button>
    </td>
  </tr>
</template>
