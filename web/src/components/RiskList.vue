<script setup lang="ts">
import type { PropType } from 'vue'
import { computed, ref } from 'vue'

import ErrorLine from '@/components/ErrorLine.vue'
import type { RisksState } from '@/lib/draftRisks'
import { refLabel, useRefLink } from '@/lib/refLink'
import { NOT_CHECKED, codeLabel, isNoteCode, sorted } from '@/lib/risks'
import type { Risk } from '@/lib/types.gen'

/**
 * What the router's own checks found in the draft, worst first, and what they
 * do not look at. It needs no assistant. The sentences are the router's, one
 * per code, and name items by id or name only. While the next read runs, the
 * last list stays and says so.
 */
const props = defineProps({
  risks: { type: Array as PropType<Risk[]>, default: () => [] },
  state: { type: String as PropType<RisksState>, default: 'idle' },
  error: { type: String, default: '' },
})

/** A longer list is cut until the reader asks for the rest. */
const SHOWN = 8

const linkOf = useRefLink()
const all = ref(false)

const rows = computed(() =>
  sorted(props.risks).map((r) => {
    const to = linkOf(r.kind, r.id)
    return {
      codes: (r.codes ?? []).map((code) => ({
        code,
        label: codeLabel(code),
        warning: !isNoteCode(code),
      })),
      text: r.text,
      // The sentence names the item already; a link is the one more way to it, never a second name.
      to,
      label: to ? refLabel(r.kind, r.id) : '',
    }
  }),
)
const shown = computed(() => (all.value ? rows.value : rows.value.slice(0, SHOWN)))
</script>

<template>
  <section aria-label="Checked by Ostiole" class="space-y-2" data-risk-list>
    <h3 class="group-title">Checked by Ostiole</h3>
    <ErrorLine v-if="state === 'failed'">{{ error }}</ErrorLine>
    <template v-else>
      <p
        v-if="state === 'reading'"
        class="text-sm text-ink-muted"
        role="status"
        aria-busy="true"
        data-checking
      >
        {{
          rows.length ? 'Checking again. The list below is from before the last edit.' : 'Checking…'
        }}
      </p>
      <p v-else-if="!rows.length" class="text-sm text-ink-muted">No risks found in this draft.</p>
      <ul v-if="rows.length" class="space-y-1.5 text-sm">
        <li
          v-for="(r, i) in shown"
          :key="i"
          data-risk
          :data-codes="r.codes.map((c) => c.code).join(' ')"
        >
          <span class="inline-flex flex-wrap gap-1 align-middle">
            <span
              v-for="c in r.codes"
              :key="c.code"
              class="badge"
              :class="{ 'badge-warn': c.warning }"
              >{{ c.label }}</span
            >
          </span>
          {{ r.text }}
          <RouterLink v-if="r.to" :to="r.to" class="link">{{ r.label }}</RouterLink>
        </li>
      </ul>
      <button
        v-if="rows.length > SHOWN"
        type="button"
        class="link text-sm"
        :aria-expanded="all"
        @click="all = !all"
      >
        {{ all ? 'Show fewer risks' : `Show all ${rows.length} risks` }}
      </button>
      <p class="text-sm text-ink-muted" data-not-checked>{{ NOT_CHECKED }}</p>
    </template>
  </section>
</template>
