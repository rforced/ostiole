<script setup lang="ts">
import { computed } from 'vue'
import type { PropType } from 'vue'

import type { AIService } from '@/lib/types.gen'

const props = defineProps({
  services: { type: Array as PropType<AIService[]>, required: true },
  /** The list's services as saved, whose order a box put back returns to. */
  saved: { type: Array as PropType<string[]>, default: () => [] },
})
const picked = defineModel<string[]>({ required: true })

const GROUPS = [
  { kind: 'assistant', title: 'Assistants' },
  { kind: 'developer', title: 'Developer tools and APIs' },
] as const

const groups = computed(() => {
  const known = new Set(props.services.map((s) => s.id))
  const out: { kind: string; title: string; services: AIService[] }[] = GROUPS.map((g) => ({
    ...g,
    services: props.services.filter((s) => s.kind === g.kind),
  }))
  // A release that drops a service leaves its ID in saved lists, where
  // validation refuses it; shown, it can be unticked.
  const gone = picked.value.filter((id) => !known.has(id))
  if (gone.length) {
    out.push({
      kind: 'gone',
      title: 'No longer in this release',
      services: gone.map((id) => ({
        id,
        name: id,
        kind: 'gone',
        domains: null,
        note: 'Untick it: a list that names it is refused.',
      })),
    })
  }
  return out
})

/** Saved services keep their saved order, so a box put back leaves the list as it was. */
function toggle(id: string, box: HTMLInputElement) {
  const was = picked.value
  const ticked = new Set(was)
  if (box.checked) ticked.add(id)
  else ticked.delete(id)
  picked.value = [
    ...props.saved.filter((s) => ticked.has(s)),
    ...was.filter((s) => ticked.has(s) && !props.saved.includes(s)),
    ...(ticked.has(id) && !was.includes(id) && !props.saved.includes(id) ? [id] : []),
  ]
}
</script>

<template>
  <div class="space-y-4">
    <fieldset v-for="g in groups" :key="g.kind" class="field-group">
      <legend>{{ g.title }}</legend>
      <ul class="grid gap-3 sm:grid-cols-2">
        <li v-for="s in g.services" :key="s.id" class="flex items-start gap-2">
          <input
            :id="`ai-service-${s.id}`"
            type="checkbox"
            class="checkbox mt-0.5"
            :checked="picked.includes(s.id)"
            @change="toggle(s.id, $event.target as HTMLInputElement)"
          />
          <div class="min-w-0">
            <label :for="`ai-service-${s.id}`">{{ s.name }}</label>
            <p v-if="s.domains?.length" class="font-mono text-xs break-all text-ink-muted">
              {{ s.domains.join(', ') }}
            </p>
            <p v-if="s.note" class="text-sm text-ink-muted">{{ s.note }}</p>
          </div>
        </li>
      </ul>
    </fieldset>
  </div>
</template>
