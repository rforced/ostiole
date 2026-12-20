<script setup lang="ts">
import { LoaderCircle } from '@lucide/vue'
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'

import { shortTime } from '@/lib/log'

/**
 * The foot of a log's table. It reads the next page as it scrolls into
 * view, or on its button, and says where the reading stopped.
 */
const props = defineProps({
  /** Older entries remain to be read. */
  more: { type: Boolean, default: false },
  busy: { type: Boolean, default: false },
  /** How many rows the table holds. */
  rows: { type: Number, default: 0 },
  /** How far back a search looked when it stopped on its budget. */
  searchedTo: { type: String, default: '' },
})
const emit = defineEmits<{ load: [] }>()

const foot = ref<HTMLElement | null>(null)
let observer: IntersectionObserver | null = null
let armSeq = 0

function inView(entries: IntersectionObserverEntry[]) {
  if (entries.some((e) => e.isIntersecting) && props.more && !props.busy) emit('load')
}

function unarm() {
  armSeq++
  if (observer && foot.value) observer.unobserve(foot.value)
}

async function arm() {
  unarm()
  if (!observer || !foot.value || !props.more || props.busy) return
  const seq = armSeq
  // Wait for the table above the foot to commit its new rows before asking
  // the browser whether the foot is still in view.
  await nextTick()
  if (seq !== armSeq || !observer || !foot.value || !props.more || props.busy) return
  observer.observe(foot.value)
}

onMounted(() => {
  if (typeof IntersectionObserver === 'undefined' || !foot.value) return
  observer = new IntersectionObserver(inView)
  if (props.more && !props.busy) observer.observe(foot.value)
})

// Observe only while another page is ready to read, and re-observe once a
// page lands so an empty table cannot queue an early hit and a short page
// that leaves the foot in view reads on.
watch([() => props.more, () => props.busy], () => {
  void arm()
})

onBeforeUnmount(() => {
  armSeq++
  observer?.disconnect()
  observer = null
})
</script>

<template>
  <div ref="foot" class="card-strip-row border-t border-line">
    <button
      v-if="more"
      type="button"
      class="btn-secondary"
      :disabled="busy"
      :aria-busy="busy"
      @click="emit('load')"
    >
      <LoaderCircle v-if="busy" class="size-4 animate-spin" aria-hidden="true" />
      Load more
    </button>
    <span v-if="searchedTo" class="text-sm text-ink-muted">
      Searched back to {{ shortTime(searchedTo) }}.
    </span>
    <span v-else-if="!more && rows" class="text-sm text-ink-muted">Start of the log.</span>
  </div>
</template>
