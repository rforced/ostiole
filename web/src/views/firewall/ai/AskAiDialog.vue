<script setup lang="ts">
import { Check } from '@lucide/vue'
import { computed, onBeforeUnmount, ref, watch } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import AppDialog from '@/components/AppDialog.vue'
import AppNotice from '@/components/AppNotice.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import FormField from '@/components/FormField.vue'
import { useAsync } from '@/lib/async'
import { describeEndpoint } from '@/lib/endpoint'
import { formatCount } from '@/lib/format'
import { someOf } from '@/lib/lists'
import type {
  AiMasked,
  AiPreviewReply,
  Alias,
  OutboundRule,
  PortForward,
  Rule,
} from '@/lib/types.gen'
import {
  OFF_TEXT,
  useAiStore,
  type ItemKind,
  type ProposedItem,
  type ProposedValue,
} from '@/stores/ai'
import { useConfigStore } from '@/stores/config'
import AliasDialog from '@/views/firewall/AliasDialog.vue'
import OutboundDialog from '@/views/firewall/OutboundDialog.vue'
import PortForwardDialog from '@/views/firewall/PortForwardDialog.vue'
import RuleDialog from '@/views/firewall/RuleDialog.vue'

/**
 * Asks the model for new rules, aliases, port forwards or outbound rules and
 * shows what it proposes. Each item opens in its editor, which adds it to the
 * draft; this dialog steps aside meanwhile, so two dialogs never stack.
 */
const open = defineModel('open', { type: Boolean, default: false })

const ai = useAiStore()
const config = useConfigStore()

const MAX = 1000
const preview = ref<AiPreviewReply | null>(null)
const stale = ref(false)
const asking = ref(false)
const stopped = ref(false)
let controller: AbortController | null = null

const host = computed(() => ai.settings?.host ?? '')
// Known from the settings: an answer already given stays to review, but nothing more is asked.
const off = computed(() => ai.settings !== null && !ai.ready)

/** A slow model is waited for; the line that says so shows after this many seconds. */
const WAIT_SHOWN = 10
const elapsed = ref(0)
let ticker = 0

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
onBeforeUnmount(() => {
  stopTicker()
  controller?.abort()
})

const clock = computed(() => {
  const m = Math.floor(elapsed.value / 60)
  return `${m}:${String(elapsed.value % 60).padStart(2, '0')}`
})

const length = computed(() => ai.question.length)
const canAsk = computed(
  () => config.draft !== null && !off.value && ai.question.trim() !== '' && length.value <= MAX,
)

watch(
  () => ai.question,
  () => {
    preview.value = null
    stale.value = false
    stopped.value = false
  },
)

/** The host this names is read each time it opens, since an admin may have moved the endpoint since. */
async function readHost() {
  try {
    await ai.loadSettings()
  } catch {
    /* the host already shown stands */
  }
}

watch(open, (now) => {
  if (now) {
    void readHost()
    return
  }
  controller?.abort()
  stopped.value = false
})

const showPreview = useAsync(async () => {
  if (!config.draft) return
  stale.value = false
  preview.value = await ai.preview(config.draft)
})

async function ask() {
  if (!config.draft || asking.value) return
  controller = new AbortController()
  asking.value = true
  stopped.value = false
  startTicker()
  try {
    const fresh = await ai.ask(config.draft, preview.value?.hash, controller.signal)
    // A Stop that came after the answer did not stop anything.
    if (ai.outcome) stopped.value = false
    if (fresh) {
      preview.value = fresh
      stale.value = true
    }
  } finally {
    stopTicker()
    asking.value = false
    controller = null
  }
}

/** Ends the request and keeps the dialog, so the question can be changed and asked again. */
function stop() {
  stopped.value = true
  controller?.abort()
}

const editing = ref<number | null>(null)
const current = computed(() => (editing.value === null ? null : (ai.items[editing.value] ?? null)))

function review(index: number) {
  editing.value = index
  open.value = false
}

function stepBack() {
  editing.value = null
  open.value = true
}

function editorOpen(kind: ItemKind) {
  return computed({
    get: () => current.value?.kind === kind,
    set: (v: boolean) => {
      if (!v) stepBack()
    },
  })
}
const aliasOpen = editorOpen('alias')
const ruleOpen = editorOpen('rule')
const forwardOpen = editorOpen('portForward')
const outboundOpen = editorOpen('outboundRule')

function value<T extends ProposedValue>(kind: ItemKind) {
  return computed(() => (current.value?.kind === kind ? (current.value.value as T) : null))
}
const aliasValue = value<Alias>('alias')
const ruleValue = value<Rule>('rule')
const forwardValue = value<PortForward>('portForward')
const outboundValue = value<OutboundRule>('outboundRule')

function saved(added: ProposedValue) {
  if (editing.value !== null) ai.markAdded(editing.value, added)
}

const KIND_LABEL: Record<ItemKind, string> = {
  alias: 'Alias',
  rule: 'Rule',
  portForward: 'Port forward',
  outboundRule: 'Outbound rule',
}

function detail(item: ProposedItem) {
  switch (item.kind) {
    case 'alias': {
      const a = item.value as Alias
      return `${a.name} · ${a.type} · ${someOf(a.entries ?? [], 4) || 'no entries'}`
    }
    case 'rule': {
      const r = item.value as Rule
      const from = describeEndpoint(r.source, true)
      const to = describeEndpoint(r.destination, true, r.destZone)
      return `${r.action} ${r.protocol} from ${from} to ${to} in ${r.zone}`
    }
    case 'portForward': {
      const f = item.value as PortForward
      const port = f.targetPort ? `:${f.targetPort}` : ''
      return `${f.protocol} ${(f.ports ?? []).join(', ')} arriving in ${f.zone} to ${f.target}${port}`
    }
    default: {
      const o = item.value as OutboundRule
      const leaves = o.noNat ? 'not translated' : o.address || 'the interface address'
      return `${o.zone}: ${o.source?.join(', ') || 'anything'} to ${o.destination?.join(', ') || 'anywhere'} as ${leaves}`
    }
  }
}

function describedBy(item: ProposedItem) {
  return (item.value as { description?: string }).description ?? ''
}

function placement(item: ProposedItem, index: number) {
  if (item.kind !== 'rule' || ai.isAdded(item)) return ''
  const { after, mate } = ai.placing(index)
  if (mate === 'above') return 'Right after the rule above it in this answer.'
  if (mate === 'below') return 'Right before the rule below it in this answer.'
  const zone = (item.value as Rule).zone
  if (after === 'top') return `At the top of the rules for ${zone}.`
  if (!after || after === 'bottom') return `At the end of the rules for ${zone}.`
  if (config.rules.some((r) => r.id === after)) return `After rule ${after}.`
  return 'The rule it was to follow is no longer in the draft, so it goes at the end.'
}

/** Five withheld words or more is most of a short question. */
const MOSTLY = 5
const MOSTLY_TEXT =
  'Most of this question was withheld. The assistant reads common English and firewall terms.'
const mostly = (list: AiMasked[]) => list.length >= MOSTLY
const withheld = (list: AiMasked[]) => list.map((m) => `${m.word} (${m.standIn})`).join(', ')

/** A path in the router's words: items[0].destination.alias is "Item 1, destination alias". */
function plainPath(path: string) {
  const at = /^items\[(\d+)\]\.?(.*)$/.exec(path)
  const tail = (at ? at[2] : path)
    ?.replace(/\[(\d+)\]/g, (_, n: string) => ` ${Number(n) + 1}`)
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .replace(/\./g, ' ')
  if (!at) return tail ?? path
  return `Item ${Number(at[1]) + 1}${tail ? `, ${tail}` : ''}`
}

const outcome = computed(() => ai.outcome)
const usage = computed(() => {
  const o = ai.outcome
  if (o?.status !== 'proposal' || !o.usage) return ''
  if (o.usage.in === 0 && o.usage.out === 0) return `${o.model}.`
  return `${o.model}: ${formatCount(o.usage.in)} tokens in, ${formatCount(o.usage.out)} out.`
})
</script>

<template>
  <AppDialog
    v-model:open="open"
    title="Ask AI"
    description="Describe what to allow, block or forward. The answer is a proposal you review before anything is added."
  >
    <div class="space-y-4">
      <AppNotice v-if="off" kind="info" role="status">{{ OFF_TEXT }}</AppNotice>
      <template v-if="!outcome">
        <FormField
          id="ai-question"
          label="Question"
          :hint="`${formatCount(length)} of ${formatCount(MAX)} characters.`"
        >
          <textarea
            id="ai-question"
            v-model="ai.question"
            class="input h-28"
            :maxlength="MAX"
            :readonly="asking"
            spellcheck="true"
          ></textarea>
        </FormField>
        <p class="text-sm text-ink-muted">
          Names and addresses become stand-ins before the question is sent. Of the words you type,
          only common English words, firewall terms and product names go as typed.
          <template v-if="host && !off">Sent to {{ host }}.</template>
        </p>
        <p v-if="asking && elapsed >= WAIT_SHOWN" class="text-sm text-ink-muted">
          Waiting for {{ host || 'the endpoint' }}, {{ clock }}. A slow model can take up to three
          minutes.
        </p>
        <AppNotice v-if="stopped && !asking" kind="info" role="status">
          Stopped. The endpoint may still finish this request and bill it.
        </AppNotice>
        <div class="space-y-2">
          <div class="flex flex-wrap items-center gap-3">
            <ActionButton
              label="Show what will be sent"
              busy-label="Reading…"
              :busy="showPreview.busy.value"
              :disabled="!canAsk || asking"
              @click="showPreview.run"
            />
            <button v-if="preview" type="button" class="link-action" @click="preview = null">
              Hide it
            </button>
          </div>
          <ErrorLine v-if="showPreview.error.value">{{ showPreview.error.value }}</ErrorLine>
          <AppNotice v-if="stale" kind="info" role="status">
            What would be sent changed since you read it. Read the new text, then ask again.
          </AppNotice>
          <template v-if="preview">
            <pre
              id="ai-preview"
              class="max-h-72 overflow-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-code break-words whitespace-pre-wrap"
              >{{ preview.text }}</pre>
            <div class="space-y-1">
              <p v-if="preview.truncated" class="text-sm text-ink-muted">
                Part of the configuration is cut to fit, so the model sees only the rest.
              </p>
              <p v-if="preview.ambiguous?.length" class="text-sm text-ink-muted">
                These names matched more than one thing. Each went out as one of them, picked by a
                fixed order of kinds:
                <span class="font-mono">{{ preview.ambiguous.join(', ') }}</span
                >.
              </p>
              <p v-if="preview.deviceOver?.length" class="text-sm text-ink-muted">
                These were read as the device of that name, not as the name set here, because the
                device chose its own name:
                <span class="font-mono">{{ preview.deviceOver.join(', ') }}</span
                >.
              </p>
              <template v-if="preview.masked?.length">
                <p class="text-sm text-ink-muted">
                  Withheld from the model:
                  <span class="font-mono">{{ withheld(preview.masked) }}</span
                  >.
                </p>
                <p v-if="mostly(preview.masked)" class="text-sm text-ink-muted">
                  {{ MOSTLY_TEXT }}
                </p>
              </template>
            </div>
          </template>
        </div>
      </template>

      <template v-else>
        <ErrorLine v-if="outcome.status === 'failed' || outcome.status === 'error'">
          {{ outcome.text }}
        </ErrorLine>

        <template v-else-if="outcome.status === 'invalid'">
          <p>The model proposed something this router would refuse.</p>
          <ul class="space-y-1 text-sm">
            <li v-for="(issue, i) in outcome.issues" :key="i">
              <span v-if="issue.path" class="text-ink-muted">{{ plainPath(issue.path) }}: </span
              >{{ issue.message }}
            </li>
          </ul>
        </template>

        <template v-else-if="outcome.status === 'proposal' || outcome.status === 'empty'">
          <div class="space-y-1">
            <h3 class="group-title">From the Model</h3>
            <p class="text-sm whitespace-pre-line">{{ outcome.explanation }}</p>
            <ul
              v-if="outcome.status === 'proposal' && outcome.warnings.length"
              class="list-disc space-y-0.5 pl-5 text-sm"
            >
              <li v-for="(w, i) in outcome.warnings" :key="i">{{ w }}</li>
            </ul>
          </div>
          <p
            v-if="outcome.status === 'proposal' && outcome.truncated"
            class="text-sm text-ink-muted"
          >
            Part of the configuration was cut to fit, so the model did not see all of it.
          </p>
          <ul v-if="outcome.status === 'proposal'" class="space-y-3">
            <li
              v-for="(item, i) in ai.items"
              :key="i"
              class="space-y-2 rounded-lg border border-line p-3"
              :aria-label="`${KIND_LABEL[item.kind]} ${i + 1}`"
            >
              <AppNotice v-if="item.flags.length && !ai.isAdded(item)" kind="warn">
                <ul class="space-y-0.5">
                  <li v-for="f in item.flags" :key="f.code + f.text" :data-flag="f.code">
                    {{ f.text }}
                  </li>
                </ul>
              </AppNotice>
              <div class="flex flex-wrap items-start justify-between gap-3">
                <div class="min-w-0 space-y-1">
                  <p class="font-medium">{{ KIND_LABEL[item.kind] }}</p>
                  <p class="font-mono text-code break-words">{{ detail(item) }}</p>
                  <p v-if="describedBy(item)" class="text-sm text-ink-muted">
                    {{ describedBy(item) }}
                  </p>
                  <p v-if="placement(item, i)" class="text-sm text-ink-muted">
                    {{ placement(item, i) }}
                  </p>
                  <p v-if="item.invented.length && !ai.isAdded(item)" class="text-sm">
                    Written by the model, not from this configuration:
                    <span class="font-mono">{{ item.invented.join(', ') }}</span
                    >.
                  </p>
                </div>
                <span v-if="ai.isAdded(item)" class="inline-flex items-center gap-1 text-ok">
                  <Check class="size-4" aria-hidden="true" /> Added to draft
                </span>
                <button
                  v-else
                  type="button"
                  class="btn-secondary"
                  :disabled="ai.blockedBy(item).length > 0"
                  @click="review(i)"
                >
                  Review and add
                </button>
              </div>
              <p
                v-if="!ai.isAdded(item) && ai.blockedBy(item).length"
                class="text-sm text-ink-muted"
              >
                Add the alias {{ ai.blockedBy(item).join(', ') }} first.
              </p>
            </li>
          </ul>
          <p v-if="usage" class="text-xs text-ink-muted">{{ usage }}</p>
        </template>

        <div v-if="ai.masked.length" class="space-y-1">
          <p class="text-sm text-ink-muted">
            Withheld from the model:
            <span class="font-mono">{{ withheld(ai.masked) }}</span
            >.
          </p>
          <p v-if="mostly(ai.masked)" class="text-sm text-ink-muted">{{ MOSTLY_TEXT }}</p>
        </div>
      </template>
    </div>
    <template #footer>
      <template v-if="!outcome">
        <button type="button" class="btn-secondary" @click="asking ? stop() : (open = false)">
          {{ asking ? 'Stop' : 'Cancel' }}
        </button>
        <ActionButton
          kind="primary"
          label="Ask"
          busy-label="Asking…"
          :busy="asking"
          :disabled="!canAsk || showPreview.busy.value"
          @click="ask"
        />
      </template>
      <template v-else>
        <button type="button" class="btn-secondary" @click="open = false">Close</button>
        <button type="button" class="btn-primary" @click="ai.clearOutcome()">Ask again</button>
      </template>
    </template>
  </AppDialog>

  <AliasDialog v-model:open="aliasOpen" :prefill="aliasValue" @saved="saved($event)" />
  <RuleDialog
    v-model:open="ruleOpen"
    :prefill="ruleValue"
    :place-after="editing === null ? '' : ai.placementFor(editing)"
    :zone="ruleValue?.zone ?? ''"
    @saved="saved($event)"
  />
  <PortForwardDialog v-model:open="forwardOpen" :prefill="forwardValue" @saved="saved($event)" />
  <OutboundDialog v-model:open="outboundOpen" :prefill="outboundValue" @saved="saved($event)" />
</template>
