<script setup lang="ts">
import { Sparkles } from '@lucide/vue'
import { computed, onMounted, ref } from 'vue'

import { useAuthStore } from '@/stores/auth'
import { useAiStore } from '@/stores/ai'
import AskAiDialog from '@/views/firewall/ai/AskAiDialog.vue'

/**
 * The header button of Rules, NAT and Aliases. It is there only for an
 * operator or an admin, and only when the assistant is on; otherwise the
 * page shows nothing of it. An answer still to be reviewed keeps the button
 * and the dialog when the assistant is turned off meanwhile.
 */
const auth = useAuthStore()
const ai = useAiStore()
const open = ref(false)

const shown = computed(() => !auth.readOnly && (ai.ready || ai.outcome?.status === 'proposal'))
const mounted = computed(() => !auth.readOnly && (ai.ready || open.value || ai.outcome !== null))

onMounted(async () => {
  if (auth.readOnly || ai.settings) return
  try {
    await ai.loadSettings()
  } catch {
    /* no assistant here, so no button */
  }
})
</script>

<template>
  <button v-if="shown" type="button" class="btn-secondary" @click="open = true">
    <Sparkles class="size-4" aria-hidden="true" /> Ask AI
  </button>
  <AskAiDialog v-if="mounted" v-model:open="open" />
</template>
