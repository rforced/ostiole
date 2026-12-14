<script setup lang="ts">
import type { PropType } from 'vue'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import { ApiError, api } from '@/lib/api'
import { errorMessage } from '@/lib/async'
import { useAuthStore } from '@/stores/auth'
import { useSystemStore } from '@/stores/system'

/**
 * Shown while an apply awaits confirmation. Counts down to the deadline,
 * lets the admin confirm or revert, and notices when the apply stopped
 * pending without a click here. The countdown is a timer, which a screen
 * reader leaves alone; the outcome is what the live region announces.
 */
const props = defineProps({
  /** ISO timestamp the server will revert at. */
  deadline: { type: String, required: true },
  /** True when reverting puts back files, not the firewall or router settings. */
  noFirewallRollback: { type: Boolean, default: false },
  /**
   * Works out what happened to an apply that stopped pending without a
   * click here: 'confirmed', 'reverted' or 'expired'. Without it the apply
   * is taken to have run out.
   */
  settle: { type: Function as PropType<(() => Promise<string>) | null>, default: null },
})
const emit = defineEmits<{ confirmed: []; reverted: [] }>()

const auth = useAuthStore()
const system = useSystemStore()
const now = ref(Date.now())
/** The request in flight: 'confirm', 'revert' or ''. */
const busy = ref('')
const error = ref('')
const outcome = ref('')

const remaining = computed(() =>
  Math.max(0, Math.round((Date.parse(props.deadline) - now.value) / 1000)),
)

let tick = 0
let poll = 0
let settling = false

/** The apply is no longer pending and nothing here ended it. */
async function ended() {
  if (settling) return
  settling = true
  const result = props.settle ? await props.settle() : 'expired'
  if (outcome.value) return
  error.value = ''
  outcome.value = result
  if (result === 'confirmed') emit('confirmed')
  else emit('reverted')
}

/**
 * A confirm or revert that got no reply may still have been made: a
 * browser drops every request in flight when the computer's addresses
 * change. The status says whether the apply still awaits confirmation.
 */
async function unanswered(e: unknown) {
  const status = await system.refresh()
  if (!system.error && !status?.pending) await ended()
  else error.value = errorMessage(e)
}

async function checkPending() {
  const status = await system.refresh()
  if (status && !status.pending && !outcome.value && !busy.value) await ended()
}

onMounted(() => {
  tick = window.setInterval(() => {
    now.value = Date.now()
  }, 250)
  poll = window.setInterval(() => void checkPending(), 2000)
})
onBeforeUnmount(() => {
  window.clearInterval(tick)
  window.clearInterval(poll)
})

async function confirm() {
  busy.value = 'confirm'
  error.value = ''
  try {
    await api.config.confirm()
    outcome.value = 'confirmed'
    await system.refresh()
    emit('confirmed')
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) await ended()
    else if (e instanceof ApiError) error.value = e.message
    else await unanswered(e)
  } finally {
    busy.value = ''
  }
}

async function revert() {
  busy.value = 'revert'
  error.value = ''
  try {
    await api.config.revert()
    outcome.value = 'reverted'
    await system.refresh()
    emit('reverted')
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) await ended()
    else if (e instanceof ApiError) error.value = e.message
    else await unanswered(e)
  } finally {
    busy.value = ''
  }
}
</script>

<template>
  <div
    class="rounded-lg border border-warn-line bg-warn-soft p-4 text-sm text-warn-ink"
    role="status"
    aria-live="polite"
  >
    <template v-if="!outcome && auth.readOnly">
      <p class="font-medium">Changes applied, awaiting confirmation.</p>
      <p class="mt-1">
        Unless an operator confirms them within
        <span role="timer" aria-live="off" class="font-mono font-semibold tabular-nums"
          >{{ remaining }}s</span
        >, the previous configuration is restored.
      </p>
      <p v-if="noFirewallRollback" class="mt-1 font-medium">
        No confirmed configuration is kept. Reverting puts back the network, services and shaping
        files, but not the firewall or the router's own settings.
      </p>
    </template>
    <template v-else-if="!outcome">
      <p class="font-medium">Changes applied, awaiting confirmation.</p>
      <p class="mt-1">
        If this page can still reach this router, confirm within
        <span role="timer" aria-live="off" class="font-mono font-semibold tabular-nums"
          >{{ remaining }}s</span
        >. Otherwise the previous configuration is restored automatically.
      </p>
      <p v-if="noFirewallRollback" class="mt-1 font-medium">
        No confirmed configuration is kept. Reverting puts back the network, services and shaping
        files, but not the firewall or the router's own settings.
      </p>
      <div class="mt-3 flex gap-2">
        <ActionButton
          kind="primary"
          label="Confirm"
          busy-label="Confirming…"
          :busy="busy === 'confirm'"
          :disabled="busy !== ''"
          @click="confirm"
        />
        <ActionButton
          label="Revert now"
          busy-label="Reverting…"
          :busy="busy === 'revert'"
          :disabled="busy !== ''"
          @click="revert"
        />
      </div>
    </template>
    <p v-else-if="outcome === 'confirmed'" class="font-medium text-ok">Confirmed and saved.</p>
    <p v-else-if="outcome === 'reverted'" class="font-medium">
      {{
        noFirewallRollback
          ? "Reverted the network, services and shaping files, but not the firewall or the router's own settings."
          : 'Reverted to the previous configuration.'
      }}
    </p>
    <p v-else class="font-medium">
      {{
        noFirewallRollback
          ? "Not confirmed in time. The network, services and shaping files were restored, but not the firewall or the router's own settings."
          : 'Not confirmed in time. The previous configuration was restored.'
      }}
    </p>
    <ErrorLine v-if="error" class="mt-2">{{ error }}</ErrorLine>
  </div>
</template>
