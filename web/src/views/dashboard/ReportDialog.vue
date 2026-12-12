<script setup lang="ts">
import type { PropType } from 'vue'
import { computed } from 'vue'

import AppDialog from '@/components/AppDialog.vue'
import { formatWhen } from '@/lib/format'
import { LEVELS, attentionOf, type StatusReport } from '@/lib/report'

/**
 * A status report in its full view: what needs attention, then every
 * section. Everything in it is shown as text.
 */
const props = defineProps({
  /** The report to show, as the router sent it. */
  report: { type: Object as PropType<StatusReport | null>, default: null },
})
const open = defineModel('open', { type: Boolean, default: false })

const shown = computed(() => props.report)
const attention = computed(() => (shown.value ? attentionOf(shown.value) : []))
const sections = computed(() => shown.value?.sections ?? [])

const description = computed(() => {
  const r = shown.value
  if (!r) return ''
  const by = r.by ? `, run by ${r.by}` : ''
  const router = r.router ? `${r.router}: ` : ''
  return `${router}${formatWhen(r.from)} to ${formatWhen(r.to)}. Built ${formatWhen(r.at)}${by}.`
})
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
    </div>

    <template #footer>
      <button type="button" class="btn-secondary" @click="open = false">Close</button>
    </template>
  </AppDialog>
</template>
