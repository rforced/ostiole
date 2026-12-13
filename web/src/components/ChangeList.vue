<script setup lang="ts">
import type { PropType } from 'vue'
import { computed, nextTick, ref, watch } from 'vue'

/** A change as the list reads it: the kind only picks a mark and a tone. */
interface ChangeLine {
  path: string
  kind: string
  before?: unknown
  after?: unknown
}

const props = defineProps({
  changes: { type: Array as PropType<ChangeLine[]>, default: () => [] },
  /** Shown when there is nothing to report. */
  emptyLabel: { type: String, default: 'No differences.' },
  /** Longer lists are cut off until the reader asks for the rest. */
  limit: { type: Number, default: 0 },
  /** The changes are lines of files, shown as written rather than as values. */
  lines: { type: Boolean, default: false },
  /** Only each path is shown: no mark and no value. */
  bare: { type: Boolean, default: false },
  /** Changes counted past the list, which the server did not send. */
  more: { type: Number, default: 0 },
})

const expanded = ref(false)
watch(
  () => props.changes,
  () => {
    expanded.value = false
  },
)

const shown = computed(() =>
  props.limit > 0 && !expanded.value ? props.changes.slice(0, props.limit) : props.changes,
)
const cut = computed(() => props.changes.length - shown.value.length)

const list = ref<HTMLUListElement>()
async function showRest() {
  expanded.value = true
  await nextTick()
  ;(list.value?.children[props.limit] as HTMLElement | undefined)?.focus()
}

const marks: Record<string, string> = { added: '+', removed: '−', changed: '~' }
const tones: Record<string, string> = {
  added: 'text-ok',
  removed: 'text-bad',
  changed: 'text-warn',
}

function scalar(v: unknown) {
  if (typeof v === 'string') return v
  if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') return String(v)
  return ''
}

/** Renders a value the way the API would have stored it. */
function value(v: unknown) {
  if (v === undefined || v === null) return 'nothing'
  if (typeof v === 'string') return `"${v}"`
  if (typeof v === 'object') return JSON.stringify(v)
  return scalar(v)
}

/** A line of a file, without the indent that only nests it. */
function line(c: ChangeLine) {
  return scalar(c.kind === 'removed' ? c.before : c.after).trimStart()
}

/** A value cut after each comma, so a long one wraps between its fields. */
function pieces(v: unknown) {
  return value(v).split(/(?<=,)/)
}
</script>

<template>
  <p v-if="!changes.length" class="text-sm text-ink-muted">{{ emptyLabel }}</p>
  <ul v-else ref="list" class="space-y-1 font-mono text-code">
    <li
      v-for="(c, i) in shown"
      :key="`${c.path}-${i}`"
      :tabindex="expanded && i === limit ? -1 : undefined"
      class="flex gap-2"
    >
      <span v-if="!bare" :class="tones[c.kind]" aria-hidden="true">{{ marks[c.kind] }}</span>
      <span class="min-w-0 wrap-break-word">
        <span class="font-medium">{{ c.path }}</span>
        <template v-if="bare" />
        <template v-else-if="lines">: {{ line(c) }}</template>
        <template v-else-if="c.kind === 'changed'">
          :
          <span class="text-ink-muted"
            ><template v-for="(p, n) in pieces(c.before)" :key="n"
              ><wbr v-if="n" />{{ p }}</template
            ></span
          >
          →
          <span
            ><template v-for="(p, n) in pieces(c.after)" :key="n"
              ><wbr v-if="n" />{{ p }}</template
            ></span
          >
        </template>
        <template v-else-if="c.kind === 'added'">
          =
          <template v-for="(p, n) in pieces(c.after)" :key="n"><wbr v-if="n" />{{ p }}</template>
        </template>
        <template v-else>
          was
          <template v-for="(p, n) in pieces(c.before)" :key="n"><wbr v-if="n" />{{ p }}</template>
        </template>
      </span>
    </li>
    <li v-if="cut > 0">
      <button type="button" class="link text-code max-sm:-my-3 max-sm:py-3" @click="showRest">
        Show {{ cut }} more
      </button>
    </li>
    <li v-if="more > 0" class="text-ink-muted">and {{ more }} more</li>
  </ul>
</template>
