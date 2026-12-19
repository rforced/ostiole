<script setup lang="ts">
import type { PropType } from 'vue'
import { computed, onBeforeUnmount, ref, watch } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import AppNotice from '@/components/AppNotice.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import { errorMessage } from '@/lib/async'
import { formatCount } from '@/lib/format'
import type { AiExplainPoint } from '@/lib/types.gen'
import { KIND_LABEL, useRefLink } from '@/lib/refLink'
import { OFF_TEXT, useAiStore } from '@/stores/ai'
import {
  fingerprint,
  useAiExplainStore,
  type ExplainKind,
  type ExplainLogTarget,
} from '@/stores/aiExplain'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'

/**
 * Asks the model to explain a rule, an alias, the system rules or the draft,
 * and shows the answer. What Ostiole checked sits under "Checked by Ostiole", above
 * everything the model wrote: the `facts` slot, then the router's own notes
 * on the reply. The model's text is in a box of its own under its own
 * heading, so a line of the model's that claims a check stays inside that box.
 * It is drawn as text, never as markup and never as a link. The `after` slot
 * sits under that box, outside it, for a line Ostiole writes about the text.
 */
const props = defineProps({
  kind: { type: String as PropType<ExplainKind>, required: true },
  /** The rule's id or the alias's name; empty for the system rules. */
  target: { type: String, default: '' },
  /** The firewall log entry to explain when kind is 'log'. */
  log: { type: Object as PropType<ExplainLogTarget | null>, default: null },
  /** False while the dialog around it is closed: nothing may be waiting then. */
  active: { type: Boolean, default: true },
})
defineEmits<{ navigate: [] }>()

const auth = useAuthStore()
const ai = useAiStore()
const explain = useAiExplainStore()
const config = useConfigStore()

const NOUN: Record<ExplainKind, string> = {
  rule: 'this rule',
  alias: 'this alias',
  system: 'the system rules',
  draft:
    "what this draft changes, old values and removed rows included, and Ostiole's risk list for it",
  review: "Ostiole's rule review findings and the rules they name",
  log: 'this log line',
}

/** A slow model is waited for; the line that says so shows after this many seconds. */
const WAIT_SHOWN = 10

const stale = ref(false)
const asking = ref(false)
const stopped = ref(false)
const previewBusy = ref(false)
const previewError = ref('')
const elapsed = ref(0)
let controller: AbortController | null = null
let previewing: AbortController | null = null
let ticker = 0

const host = computed(() => ai.settings?.host ?? '')
const off = computed(
  () => ai.settings !== null && (props.kind === 'log' ? !ai.logsReady : !ai.ready),
)
const offText = computed(() =>
  props.kind === 'log' && ai.ready && !ai.logsReady
    ? 'Sending firewall log lines to the AI assistant is turned off.'
    : OFF_TEXT,
)
const canAsk = computed(
  () =>
    !auth.readOnly &&
    (props.kind === 'log' ? props.log !== null && ai.logsReady : config.draft !== null && ai.ready),
)

const preview = computed(() => explain.previewOf(props.kind, props.target, props.log))
const outcome = computed(() => explain.outcome(props.kind, props.target, props.log))
const explained = computed(() => (outcome.value?.status === 'explained' ? outcome.value : null))
const failure = computed(() => (outcome.value?.status === 'failed' ? outcome.value.text : ''))
const ruleHeld = computed(
  () => props.kind === 'rule' && !!config.draft?.rules?.some((r) => r.id === props.target),
)
const loadsFacts = computed(() => ruleHeld.value || (props.kind === 'log' && props.log !== null))
const factsEntry = computed(() => explain.factsOf(props.kind, props.target, props.log))
const facts = computed(() => {
  const checks = factsEntry.value.checks
  const extra = (outcome.value?.facts ?? []).filter((f) => !checks.includes(f))
  return [...checks, ...extra]
})
const factsReading = computed(() => loadsFacts.value && factsEntry.value.state === 'reading')
const EMPTY: Partial<Record<ExplainKind, string>> = {
  rule: 'No risks found.',
  log: 'Not a routine block.',
}
const factsEmpty = computed(() => {
  if (factsEntry.value.state === 'reading') return 'Reading…'
  if (factsEntry.value.state === 'read') return EMPTY[props.kind] ?? ''
  return ''
})

function stopTicker() {
  window.clearInterval(ticker)
  ticker = 0
}

function startTicker() {
  const began = Date.now()
  elapsed.value = 0
  stopTicker()
  ticker = window.setInterval(() => {
    elapsed.value = Math.floor((Date.now() - began) / 1000)
  }, 1000)
}

const clock = computed(() => {
  const m = Math.floor(elapsed.value / 60)
  return `${m}:${String(elapsed.value % 60).padStart(2, '0')}`
})

function abortAll() {
  controller?.abort()
  previewing?.abort()
}

// The draft changed, the panel is for another item or it was closed: nothing it waited for applies.
function forget() {
  abortAll()
  stopTicker()
  controller = null
  previewing = null
  asking.value = false
  previewBusy.value = false
  stale.value = false
  stopped.value = false
  previewError.value = ''
}
// What each kind depends on: draft on saved+draft, log only on sign-out and closing, the rest on the draft.
watch(
  () =>
    props.kind === 'draft'
      ? explain.draftGeneration
      : props.kind === 'log'
        ? explain.logGeneration
        : explain.generation,
  forget,
)
// A sentence about a read-out or a stale text is about the draft as it was. A move of what is saved alone leaves it true.
let noted = ''
const note = () => (noted = fingerprint(config.draft))
watch(
  () => config.edits,
  () => {
    if (props.kind === 'log') return
    if ((!previewError.value && !stale.value) || fingerprint(config.draft) === noted) return
    previewError.value = ''
    stale.value = false
  },
)
watch(() => [props.kind, props.target, props.log?.seq, props.log?.time], forget)
watch(
  () => props.active,
  (on) => {
    if (!on) forget()
  },
)

// Ostiole's notes on a rule or a log line show before anything is sent, to every role and with the assistant off.
let factsLoad: AbortController | null = null
let factsFor = ''
watch(
  () => [
    props.active,
    props.kind,
    props.target,
    props.log?.seq,
    props.log?.time,
    props.kind === 'rule' ? config.edits : 0,
    props.kind === 'log' ? explain.logGeneration : explain.generation,
  ],
  ([active, kind, target, seq, time, , gen]) => {
    const want =
      active && ((kind === 'rule' && ruleHeld.value) || (kind === 'log' && props.log))
        ? `${kind}\n${target}\n${seq}\n${time}\n${gen}\n${kind === 'rule' ? fingerprint(config.draft) : ''}`
        : ''
    if (want === factsFor) return
    factsFor = want
    factsLoad?.abort()
    factsLoad = null
    if (!want || factsEntry.value.state === 'read') return
    const mine = new AbortController()
    factsLoad = mine
    void explain.loadFacts(props.kind, props.target, mine.signal, props.log ?? undefined)
  },
  { immediate: true },
)

onBeforeUnmount(() => {
  stopTicker()
  abortAll()
  factsLoad?.abort()
})

async function showPreview() {
  if (previewBusy.value || factsReading.value || !canAsk.value) return
  const mine = new AbortController()
  previewing = mine
  previewBusy.value = true
  previewError.value = ''
  stale.value = false
  try {
    await explain.preview(props.kind, props.target, mine.signal, props.log ?? undefined)
  } catch (e) {
    if (!mine.signal.aborted) {
      previewError.value = errorMessage(e)
      note()
    }
  } finally {
    if (previewing === mine) {
      previewing = null
      previewBusy.value = false
    }
  }
}

async function run() {
  if (asking.value || factsReading.value || !canAsk.value) return
  const mine = new AbortController()
  controller = mine
  asking.value = true
  stopped.value = false
  stale.value = false
  explain.forget(props.kind, props.target, props.log)
  startTicker()
  try {
    const fresh = await explain.explain(
      props.kind,
      props.target,
      preview.value?.hash,
      mine.signal,
      props.log ?? undefined,
    )
    if (controller === mine) {
      // A Stop that came after the answer did not stop anything.
      if (outcome.value) stopped.value = false
      if (fresh) {
        stale.value = true
        note()
      }
    }
  } finally {
    if (controller === mine) {
      stopTicker()
      asking.value = false
      controller = null
    }
  }
}

function hide() {
  stale.value = false
  explain.hidePreview(props.kind, props.target, props.log)
}

function stop() {
  stopped.value = true
  controller?.abort()
}

const label = computed(() => {
  if (failure.value) return 'Try again'
  return explained.value ? 'Explain again' : 'Explain'
})

const linkOf = useRefLink()

/** Points or suggestions with where each reference leads and how it reads. */
const linked = (list: AiExplainPoint[]) =>
  list.map((p) => ({
    text: p.text,
    ref: p.ref,
    label: `${KIND_LABEL[p.kind] ?? p.kind} ${p.ref}`,
    to: linkOf(p.kind, p.ref),
  }))

const points = computed(() => linked(explained.value?.points ?? []))
const suggestions = computed(() => linked(explained.value?.suggestions ?? []))

const usage = computed(() => {
  const e = explained.value
  if (!e?.usage) return ''
  if (e.usage.in === 0 && e.usage.out === 0) return `${e.model}.`
  return `${e.model}: ${formatCount(e.usage.in)} tokens in, ${formatCount(e.usage.out)} out.`
})
</script>

<template>
  <div class="space-y-4">
    <section
      v-if="$slots.facts || facts.length || loadsFacts"
      aria-label="Checked by Ostiole"
      class="space-y-1"
      data-checked
    >
      <h3 class="group-title">Checked by Ostiole</h3>
      <slot name="facts" />
      <ul v-if="facts.length" class="list-disc space-y-0.5 pl-5 text-sm" data-facts>
        <li v-for="(f, i) in facts" :key="i">{{ f }}</li>
      </ul>
      <p v-else-if="loadsFacts && factsEmpty" class="text-sm text-ink-muted" data-facts-empty>
        {{ factsEmpty }}
      </p>
      <ErrorLine v-if="loadsFacts && factsEntry.error">{{ factsEntry.error }}</ErrorLine>
    </section>

    <template v-if="!auth.readOnly">
      <AppNotice v-if="off" kind="info" role="status">{{ offText }}</AppNotice>
      <p class="text-sm text-ink-muted">
        This router's configuration and device list go as they are, with {{ NOUN[kind] }}.
        <template v-if="kind === 'system'">
          That includes the reverse proxy's access entries, with their descriptions and sources, and
          each zone's anti-lockout source list.
        </template>
        <template v-if="kind === 'draft'">
          Settings in the other parts, DHCP, DNS, notifications, the reverse proxy, cron jobs and
          sign-in among them, go only as a count of how many changed in each part.
        </template>
        <template v-if="host && !off">Sent to {{ host }}.</template>
      </p>

      <div class="space-y-2">
        <div class="flex flex-wrap items-center gap-3">
          <ActionButton
            label="Show what will be sent"
            busy-label="Reading…"
            :busy="previewBusy"
            :disabled="!canAsk || asking || factsReading"
            @click="showPreview"
          />
          <button v-if="preview" type="button" class="link-action" @click="hide">Hide it</button>
          <span class="grow"></span>
          <button v-if="asking" type="button" class="btn-secondary" @click="stop">Stop</button>
          <ActionButton
            kind="primary"
            :label="label"
            busy-label="Explaining…"
            :busy="asking"
            :disabled="!canAsk || previewBusy || factsReading"
            @click="run"
          />
        </div>
        <ErrorLine v-if="previewError">{{ previewError }}</ErrorLine>
        <AppNotice v-if="stale" kind="info" role="status">
          What would be sent changed since you read it. Read the new text, then explain again.
        </AppNotice>
        <template v-if="preview">
          <pre
            id="explain-preview"
            class="max-h-72 overflow-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-code break-words whitespace-pre-wrap"
            >{{ preview.text }}</pre>
          <p v-if="preview.truncated" class="text-sm text-ink-muted">
            Part of what will be sent is cut to fit, so the model sees only the rest.
          </p>
        </template>
      </div>

      <p v-if="asking && elapsed >= WAIT_SHOWN" class="text-sm text-ink-muted">
        Waiting for {{ host || 'the endpoint' }}, {{ clock }}. A slow model can take several
        minutes.
      </p>
      <AppNotice v-if="stopped && !asking" kind="info" role="status">
        Stopped. The endpoint may still finish this request and bill it.
      </AppNotice>
      <ErrorLine v-if="failure">{{ failure }}</ErrorLine>
    </template>

    <template v-if="explained">
      <section
        aria-label="From the Model"
        class="space-y-3 rounded-lg border border-line p-3"
        data-model-box
      >
        <h3 class="group-title">From the Model</h3>
        <p class="whitespace-pre-line">{{ explained.summary }}</p>
        <ul v-if="points.length" class="space-y-1.5 text-sm">
          <li v-for="(p, i) in points" :key="i" data-point>
            <span v-if="p.ref"
              ><RouterLink v-if="p.to" :to="p.to" class="link" @click="$emit('navigate')">{{
                p.label
              }}</RouterLink
              ><span v-else class="text-ink-muted" data-unlinked>{{ p.label }}</span
              >{{ ':' }}</span
            >
            {{ p.text }}
          </li>
        </ul>
        <div v-if="suggestions.length" class="space-y-1 border-t border-line pt-2" data-suggestions>
          <p class="text-sm font-medium">Suggestions</p>
          <p class="text-sm text-ink-muted">The assistant's own opinion, not checked by Ostiole.</p>
          <ul class="space-y-1.5 text-sm">
            <li v-for="(s, i) in suggestions" :key="i" data-suggestion>
              <span v-if="s.ref"
                ><RouterLink v-if="s.to" :to="s.to" class="link" @click="$emit('navigate')">{{
                  s.label
                }}</RouterLink
                ><span v-else class="text-ink-muted" data-unlinked>{{ s.label }}</span
                >{{ ':' }}</span
              >
              {{ s.text }}
            </li>
          </ul>
        </div>
        <div v-if="explained.caveats.length" class="space-y-1">
          <p class="text-sm font-medium">Caveats</p>
          <ul class="list-disc space-y-0.5 pl-5 text-sm">
            <li v-for="(c, i) in explained.caveats" :key="i">{{ c }}</li>
          </ul>
        </div>
      </section>
      <slot name="after" />
      <p v-if="explained.truncated" class="text-sm text-ink-muted">
        Part of what was sent was cut to fit, so the model did not see all of it.
      </p>
      <p v-if="explained.cut" class="text-sm text-ink-muted">
        Some of the model's text was cut to fit.
      </p>
      <p v-if="usage" class="text-xs text-ink-muted">{{ usage }}</p>
    </template>
  </div>
</template>
