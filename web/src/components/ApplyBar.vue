<script setup lang="ts">
import { AlertTriangle } from '@lucide/vue'
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute } from 'vue-router'

import ActionButton from '@/components/ActionButton.vue'
import ApplyPending from '@/components/ApplyPending.vue'
import ChangeList from '@/components/ChangeList.vue'
import RiskList from '@/components/RiskList.vue'
import type { ApiIssue, Config, Drift } from '@/lib/api'
import { ApiError, api } from '@/lib/api'
import { applyWithConfirm } from '@/lib/apply'
import { errorMessage } from '@/lib/async'
import { useDraftRisks } from '@/lib/draftRisks'
import { useNarrow } from '@/lib/media'
import { CHECKS_COUNT, CHECKS_FAILED, losesAccessOrOpens, summary } from '@/lib/risks'
import { useCanExplain } from '@/stores/aiExplain'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { useConfirmStore } from '@/stores/confirm'
import { useSystemStore } from '@/stores/system'
import ExplainPanel from '@/views/firewall/ai/ExplainPanel.vue'

const CONFIRM_SECONDS = 60
const SHOWN_CHANGES = 20
/** How often the status is read again while the bar shows what an update left. */
const DRIFT_POLL_MS = 15000
/** How long an outcome stays on screen before the bar goes away. */
const LINGER_MS = 2500

const auth = useAuthStore()
const config = useConfigStore()
const confirm = useConfirmStore()
const system = useSystemStore()
const route = useRoute()

const busy = ref(false)
const reloading = ref(false)
/** The server refused the draft's apply: it was read before another save. */
const refused = ref(false)
const stale = computed(() => config.stale || refused.value)
const error = ref('')
const issues = ref<ApiIssue[]>([])
const showChanges = ref(false)
/**
 * The apply awaiting confirmation: one this tab made, or the server's,
 * whichever tab made it and across a reload, so the countdown is on every
 * page. Kept a moment after it settles so the outcome can be read.
 */
const pending = ref<{ deadline: string; noFirewallRollback?: boolean } | null>(null)
/** Whether pending is only lingering to show an outcome after settling. */
const lingering = ref(false)
/** The draft as this tab applied it, until that apply settles. */
let applied: Config | null = null
/** Whether that apply was of the saved configuration, to bring in a drift. */
let driftApplied = false

/** The wizard shows its own apply. */
const onWizard = computed(() => route?.name === 'wizard')
/**
 * What applying the saved configuration again would change: what this
 * version renders differently from what the router runs. An apply of the
 * draft brings it in too, so it shows only while there is no draft.
 */
const drift = computed(() => {
  const d = system.status?.drift
  if (!d?.parts?.length || config.dirty || pending.value !== null || auth.readOnly) return null
  return d
})
/** A viewer has nothing to apply, but sees an apply that is waiting. */
const visible = computed(
  () =>
    !onWizard.value &&
    ((config.dirty && !auth.readOnly) || pending.value !== null || drift.value !== null),
)
const count = computed(() => (drift.value ? drift.value.changes : config.changes.length))

/**
 * The lines the drift is made of, read when the list is opened and again
 * whenever the status says the drift moved.
 */
const driftLines = ref<Drift | null>(null)
async function readDrift() {
  try {
    driftLines.value = await api.config.drift()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}
watch(
  () => JSON.stringify(drift.value),
  () => {
    driftLines.value = null
    if (drift.value && showChanges.value) void readDrift()
  },
)
watch(showChanges, (open) => {
  if (open && drift.value && !driftLines.value) void readDrift()
})

/**
 * While it shows, the drift is read again: the proxy follows on its own. A
 * list opened for the drift or for a draft closes as the bar turns to the
 * other.
 */
let poll: number | null = null
watch(
  () => drift.value !== null,
  (shown) => {
    showChanges.value = false
    window.clearInterval(poll ?? undefined)
    poll = shown ? window.setInterval(() => void system.refresh(), DRIFT_POLL_MS) : null
  },
  { immediate: true },
)
onBeforeUnmount(() => window.clearInterval(poll ?? undefined))

watch(
  [
    () => system.status?.pending?.deadline,
    () => system.status?.pending?.noFirewallRollback,
    onWizard,
  ],
  ([deadline, noFirewallRollback, wizard]) => {
    if (deadline && !wizard) {
      if (pending.value?.deadline !== deadline) {
        lingering.value = false
        pending.value = { deadline, noFirewallRollback }
      } else if (noFirewallRollback && !pending.value.noFirewallRollback) {
        pending.value = { deadline, noFirewallRollback }
      }
    }
  },
  { immediate: true },
)

/**
 * What the draft shows beyond its changes: a draft that can still be applied.
 * Not a drift, not an apply that waits, not a draft the saved configuration
 * has moved on from. None of the checks below is made otherwise. Opened, it
 * has three regions, none inside another's scroll (the risk list, the
 * panel, the changes), so the risks stay in view whatever the model writes.
 */
const forDraft = computed(
  () =>
    config.dirty &&
    !auth.readOnly &&
    !onWizard.value &&
    pending.value === null &&
    drift.value === null &&
    !stale.value,
)
const { risks, state: risksState, error: risksError } = useDraftRisks(forDraft)
/** What the folded bar says of the checks: the count and the worst level, that they run, or that they did not. */
const strip = computed(() => {
  if (!forDraft.value) return null
  if (risksState.value === 'failed')
    return { text: 'Risks not checked', warning: true, busy: false }
  const found = summary(risks.value)
  const busy = risksState.value === 'reading'
  if (!found) return busy ? { text: 'Checking risks…', warning: false, busy } : null
  const text = `${found.count} ${found.count === 1 ? 'risk' : 'risks'} · ${found.level}`
  return { text: busy ? `${text} · checking…` : text, warning: found.level === 'warning', busy }
})
/** A draft always has its risk list to open, whatever the change list holds. */
const toggleLabel = computed(
  () =>
    `${showChanges.value ? 'Hide' : 'Show'} ${count.value ? `${count.value} ${count.value === 1 ? 'change' : 'changes'}` : 'details'}`,
)
/** The line under the model's text. Never from the list of an older draft, and never silent when the checks did not run. */
const checksLine = computed(() => {
  if (risksState.value === 'failed') return CHECKS_FAILED
  return risksState.value === 'ready' && losesAccessOrOpens(risks.value) ? CHECKS_COUNT : ''
})
/** The assistant is a help here, never a step: the panel shows only when it is ready. */
const canExplain = useCanExplain()
const showPanel = computed(() => forDraft.value && canExplain.value)

watch(
  () => config.dirty,
  (dirty) => {
    error.value = ''
    issues.value = []
    refused.value = false
    if (!dirty) showChanges.value = false
    if (dirty && lingering.value) {
      lingering.value = false
      pending.value = null
    }
  },
)

/**
 * Below lg the bar is docked over the bottom of the page. --dock is how
 * much of the page it covers, so the page and the toasts can clear it.
 * Above lg nothing reads it, so nothing measures.
 */
const bar = ref<HTMLElement | null>(null)
const narrow = useNarrow()
let observer: ResizeObserver | null = null
function undock() {
  observer?.disconnect()
  observer = null
  document.documentElement.style.removeProperty('--dock')
}
watch(
  [bar, narrow],
  ([el, docked]) => {
    undock()
    if (!el || !docked || typeof ResizeObserver !== 'function') return
    observer = new ResizeObserver(() => {
      document.documentElement.style.setProperty('--dock', `${el.offsetHeight}px`)
    })
    observer.observe(el)
  },
  { flush: 'post' },
)
onBeforeUnmount(undock)

async function apply() {
  busy.value = true
  error.value = ''
  issues.value = []
  try {
    const draft = JSON.parse(JSON.stringify(config.draft)) as Config
    const ofDrift = drift.value !== null
    await api.config.check(draft)
    const res = await applyWithConfirm(draft, config.base, CONFIRM_SECONDS)
    applied = draft
    driftApplied = ofDrift
    lingering.value = false
    pending.value = {
      deadline: res.deadline ?? '',
      noFirewallRollback: Boolean(res.noFirewallRollback),
    }
    // The kernel changed the moment the apply returned, not when it is
    // confirmed, so anything showing live state is stale from here.
    config.markApplied()
    await system.refresh()
  } catch (e) {
    if (e instanceof ApiError && e.status === 409 && e.code === 'stale') {
      await config.resync()
      if (config.dirty) refused.value = true
      else error.value = e.message
    } else if (e instanceof ApiError) {
      error.value = e.message
      issues.value = e.issues
    } else {
      error.value = errorMessage(e)
      // An apply from somewhere else may be what awaits confirmation.
      await system.refresh()
    }
  } finally {
    busy.value = false
  }
}

async function reload() {
  const ok = await confirm.ask({
    question: 'Reload the saved configuration?',
    description: 'This draft is dropped.',
    confirmLabel: 'Reload',
  })
  if (!ok) return
  reloading.value = true
  await config.load(true)
  reloading.value = false
  if (config.error) error.value = config.error
}

function linger() {
  const shown = pending.value
  lingering.value = true
  window.setTimeout(() => {
    if (pending.value === shown) {
      lingering.value = false
      pending.value = null
    }
  }, LINGER_MS)
}

async function confirmed() {
  // Read the saved configuration back rather than assume it, so a confirm
  // for an apply made before a reload or in another tab updates this tab.
  if (!(await config.resync(applied)) && applied) config.markSaved(applied)
  applied = null
  linger()
}

async function reverted() {
  // Keep the draft so the admin can fix it and try again.
  applied = null
  config.markApplied()
  await system.refresh()
  linger()
}

/**
 * What happened to an apply that stopped pending without a click here.
 * Only a confirm writes the saved configuration, so a changed one means
 * it was confirmed somewhere else.
 */
async function settle() {
  const changed = await config.resync(applied)
  applied = null
  // A confirm of the saved configuration saves nothing new: what it
  // brought in is gone from the status instead.
  if (changed || (driftApplied && !system.status?.drift)) return 'confirmed'
  return Date.now() >= Date.parse(pending.value?.deadline ?? '') ? 'expired' : 'reverted'
}
</script>

<template>
  <Transition name="bar">
    <div
      v-if="visible"
      ref="bar"
      class="sticky top-0 z-30 grid max-h-dvh grid-rows-[1fr] max-lg:fixed max-lg:inset-x-0 max-lg:top-auto max-lg:bottom-0"
    >
      <div class="flex min-h-0 flex-col overflow-hidden">
        <div
          class="flex min-h-0 flex-col border-b border-line bg-surface px-6 py-3 max-lg:border-t max-lg:border-b-0 max-lg:px-[max(1.5rem,env(safe-area-inset-left),env(safe-area-inset-right))] max-lg:pb-[calc(0.75rem+env(safe-area-inset-bottom))] max-sm:px-4"
        >
          <ApplyPending
            v-if="pending"
            :key="pending.deadline"
            :deadline="pending.deadline"
            :no-firewall-rollback="pending.noFirewallRollback"
            :settle="settle"
            :data-settled="lingering ? 'true' : undefined"
            @confirmed="confirmed"
            @reverted="reverted"
          />
          <div v-else class="flex min-h-0 flex-col gap-2">
            <div class="flex shrink-0 flex-wrap items-center gap-3 text-sm">
              <AlertTriangle class="size-4 text-warn" aria-hidden="true" />
              <span v-if="stale" role="alert" class="font-medium"
                >This router's configuration changed since this draft was read. Reload to see what
                is saved; this draft is dropped.</span
              >
              <span v-else-if="drift" class="font-medium"
                >Not applied with this version: {{ (drift.parts ?? []).join(', ') }}.</span
              >
              <span v-else class="font-medium">Unapplied changes.</span>
              <button
                v-if="count || forDraft"
                type="button"
                class="link max-sm:-my-3 max-sm:py-3"
                :aria-expanded="showChanges"
                @click="showChanges = !showChanges"
              >
                {{ toggleLabel }}
              </button>
              <span
                v-if="strip"
                class="badge"
                :class="{ 'badge-warn': strip.warning }"
                :aria-busy="strip.busy"
                data-risk-strip
                >{{ strip.text }}</span
              >
              <div class="ml-auto flex gap-2 max-sm:ml-0 max-sm:w-full">
                <ActionButton
                  v-if="stale"
                  kind="primary"
                  class="max-sm:flex-1"
                  label="Reload"
                  busy-label="Reloading…"
                  :busy="reloading"
                  @click="reload"
                />
                <template v-else>
                  <button
                    v-if="!drift"
                    type="button"
                    class="btn-secondary"
                    :disabled="busy"
                    @click="config.discard()"
                  >
                    Discard
                  </button>
                  <ActionButton
                    kind="primary"
                    class="max-sm:flex-1"
                    :label="`Apply with ${CONFIRM_SECONDS}s confirmation`"
                    busy-label="Applying…"
                    :busy="busy"
                    @click="apply"
                  />
                </template>
              </div>
            </div>
            <ChangeList
              v-if="showChanges && drift"
              :changes="driftLines?.changes ?? []"
              :more="driftLines?.more ?? 0"
              :empty-label="driftLines ? 'No differences.' : 'Reading…'"
              :limit="SHOWN_CHANGES"
              lines
              class="min-h-0 overflow-y-auto max-lg:max-h-[40dvh]"
            />
            <div
              v-else-if="forDraft"
              v-show="showChanges"
              class="flex max-h-[70dvh] min-h-0 flex-col gap-3 overflow-hidden"
              data-draft-details
            >
              <RiskList
                v-if="showChanges"
                :risks="risks"
                :state="risksState"
                :error="risksError"
                class="max-h-[22dvh] shrink-0 overflow-y-auto"
                tabindex="0"
              />
              <section
                v-if="showPanel"
                aria-label="Explain this draft"
                class="max-h-[28dvh] shrink-0 space-y-2 overflow-y-auto"
                tabindex="0"
                data-draft-explain
              >
                <h3 class="group-title">Explain This Draft</h3>
                <ExplainPanel kind="draft">
                  <template v-if="checksLine" #after>
                    <p class="text-sm font-medium" data-checks-line>{{ checksLine }}</p>
                  </template>
                </ExplainPanel>
              </section>
              <div
                v-if="showChanges"
                role="region"
                aria-label="Changes"
                class="min-h-0 flex-1 overflow-y-auto"
                tabindex="0"
                data-draft-changes
              >
                <ChangeList :changes="config.changes" :limit="SHOWN_CHANGES" />
              </div>
            </div>
            <ChangeList
              v-else-if="showChanges"
              :changes="config.changes"
              :limit="SHOWN_CHANGES"
              class="min-h-0 overflow-y-auto max-lg:max-h-[40dvh]"
            />
            <div
              v-if="error"
              role="alert"
              class="max-h-[20dvh] shrink-0 overflow-y-auto text-sm text-bad"
            >
              <p>{{ error }}</p>
              <ul v-if="issues.length" class="mt-1 list-disc pl-5">
                <li v-for="i in issues" :key="i.path + i.message">
                  <span class="font-mono">{{ i.path }}</span
                  >: {{ i.message }}
                </li>
              </ul>
            </div>
          </div>
        </div>
      </div>
    </div>
  </Transition>
</template>
