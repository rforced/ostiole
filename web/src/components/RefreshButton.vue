<script setup lang="ts">
import { RefreshCw } from '@lucide/vue'

/** The one refresh button. Disabled and spinning while its loader runs. */
defineProps({
  busy: { type: Boolean, default: false },
  label: { type: String, default: 'Refresh' },
  busyLabel: { type: String, default: 'Refreshing…' },
  /** Off for a reason other than being busy, e.g. nothing to check. */
  disabled: { type: Boolean, default: false },
})
defineEmits<{ click: [] }>()
</script>

<template>
  <button
    type="button"
    class="btn-secondary"
    :disabled="busy || disabled"
    :aria-busy="busy"
    @click="$emit('click')"
  >
    <RefreshCw class="size-4" :class="{ 'animate-spin': busy }" aria-hidden="true" />
    {{ busy ? busyLabel : label }}
  </button>
</template>
