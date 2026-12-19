<script setup lang="ts">
import { computed, nextTick, onMounted, ref, watch } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import AppNotice from '@/components/AppNotice.vue'
import ConfirmButton from '@/components/ConfirmButton.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import FormField from '@/components/FormField.vue'
import SectionCard from '@/components/SectionCard.vue'
import ToggleRow from '@/components/ToggleRow.vue'
import { useAsync } from '@/lib/async'
import { formatWhen } from '@/lib/format'
import type { Effort, Mode } from '@/lib/types.gen'
import { SELF_SIGNED, failureText, settingsText, staleSettings, useAiStore } from '@/stores/ai'

const ai = useAiStore()

const enabled = ref(false)
const reportOn = ref(false)
const sendLogsOn = ref(false)
const endpointInput = ref('')
const model = ref('')
const effort = ref<Effort>('low')
const typingModel = ref(false)
const keyInput = ref('')
const replacing = ref(false)
const keyCleared = ref(false)
const failure = ref('')
const tested = ref<{ ok: boolean; text: string; mode?: Mode } | null>(null)

const savedEndpoint = computed(() => ai.settings?.endpoint ?? '')
const savedModel = computed(() => ai.settings?.model ?? '')
const savedEffort = computed<Effort>(() => ai.settings?.effort ?? 'low')

// A field the person has changed is theirs; a read of the settings moves the rest.
watch(
  () => ai.settings,
  (s, was) => {
    if (!s) return
    enabled.value = s.enabled
    reportOn.value = s.report === true
    sendLogsOn.value = s.sendLogs === true
    if (!was || endpointInput.value === (was.endpoint ?? '')) endpointInput.value = s.endpoint ?? ''
    if (!was || model.value === was.model) model.value = s.model
    if (!was || effort.value === (was.effort ?? 'low')) effort.value = s.effort ?? 'low'
  },
  { immediate: true },
)

/** The form as the saved settings have it. */
function reseed() {
  endpointInput.value = savedEndpoint.value
  model.value = savedModel.value
  effort.value = savedEffort.value
  typingModel.value = false
  keyInput.value = ''
  replacing.value = false
  tested.value = null
}

/** What the router makes of an address, for telling a change from a respelling. */
function normalEndpoint(raw: string) {
  const m = /^(https?):\/\/([^/?#]*)(.*)$/i.exec(raw.trim())
  if (!m) return raw.trim()
  const [, scheme = '', authority = '', rest = ''] = m
  const kind = scheme.toLowerCase()
  const host = authority.toLowerCase().replace(kind === 'http' ? /:80$/ : /:443$/, '')
  const bare = rest.replace(/\/+$/, '')
  // The router refuses an empty segment, so it is no respelling of any saved address.
  if (bare.includes('//')) return raw.trim()
  const path = bare.replace(/\/chat\/completions$/, '').replace(/\/+$/, '')
  return `${kind}://${host}${path}`
}

const keySet = computed(() => ai.settings?.keySet === true)
const typedKey = computed(() => keyInput.value.trim())
const typedEndpoint = computed(() => normalEndpoint(endpointInput.value))

const endpointDirty = computed(() => typedEndpoint.value !== savedEndpoint.value)
const keyDirty = computed(() => typedKey.value !== '')
const modelDirty = computed(() => model.value.trim() !== savedModel.value)
const effortDirty = computed(() => effort.value !== savedEffort.value)
const dirty = computed(
  () => endpointDirty.value || keyDirty.value || modelDirty.value || effortDirty.value,
)
const highEffort = (e: Effort) => e === 'medium' || e === 'high'

// A key saved for the endpoint that is saved goes with the save only while the endpoint stays.
const keyEditing = computed(() => !keySet.value || replacing.value || endpointDirty.value)
const dropsKey = computed(
  () => keySet.value && endpointDirty.value && typedEndpoint.value !== '' && !keyDirty.value,
)
const reportSaved = computed(() => ai.settings?.report === true)
const logsSaved = computed(() => ai.settings?.sendLogs === true)
const savedSwitches = computed(() => [
  ...(reportSaved.value ? ['status report summaries'] : []),
  ...(logsSaved.value ? ['sending firewall log lines'] : []),
])
function joinList(items: string[]) {
  if (items.length <= 1) return items[0] ?? ''
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`
}
const turnsOff = computed(
  () =>
    (ai.settings?.enabled === true || savedSwitches.value.length > 0) &&
    endpointDirty.value &&
    typedEndpoint.value !== '',
)
const turnsOffText = computed(() => {
  const extras = savedSwitches.value
  if (ai.settings?.enabled !== true) {
    return `Saving a new endpoint turns ${joinList(extras)} off.`
  }
  return extras.length > 0
    ? `Saving a new endpoint turns ${joinList(['the assistant', ...extras])} off. Then load its models, pick one and turn the assistant on.`
    : 'Saving a new endpoint turns the assistant off. Then load its models, pick one and turn it on.'
})
/** What turns off with the assistant: the secondary switches, when they are switched on. */
const offLead = computed(() =>
  savedSwitches.value.length > 0
    ? `${joinList(['The AI assistant', ...savedSwitches.value])} turn off`
    : 'The AI assistant turns off',
)

const typedHttp = computed(() => /^http:\/\//i.test(endpointInput.value.trim()))
const plainHttp = computed(() => typedHttp.value || ai.settings?.plainHttp === true)
const httpLead = computed(() =>
  typedHttp.value ? 'This endpoint uses plain http.' : 'The saved endpoint uses plain http.',
)

// The list is the saved endpoint's; with another address typed it belongs to no endpoint.
const modelsState = computed(() => (endpointDirty.value ? 'none' : (ai.models?.state ?? 'none')))
const listed = computed(
  () => modelsState.value === 'listed' && (ai.models?.models ?? []).length > 0,
)
const choosing = computed(() => listed.value && !typingModel.value)
// A model the list lacks stays chosen, and says so, so it is not taken for one the endpoint offers.
const options = computed(() => {
  const ids = (ai.models?.models ?? []).map((m) => m.id)
  const lacking = model.value && !ids.includes(model.value)
  return [
    ...(lacking ? [{ id: model.value, label: `${model.value} (not in the list)` }] : []),
    ...ids.map((id) => ({ id, label: id })),
  ]
})
const skipped = computed(() => {
  const n = endpointDirty.value ? 0 : (ai.models?.skipped ?? 0)
  if (n === 0) return ''
  return n === 1
    ? '1 entry had a name Ostiole cannot use.'
    : `${n} entries had names Ostiole cannot use.`
})
const cutShort = computed(() => !endpointDirty.value && ai.models?.truncated === true)
const modelHint = computed(() => {
  switch (modelsState.value) {
    case 'listed':
      return (ai.models?.models ?? []).length > 0
        ? `Loaded ${formatWhen(ai.models?.fetchedAt)}.`
        : "The endpoint listed no models. Type the model's name."
    case 'unlisted':
      return "This endpoint does not list its models. Type the model's name."
    default:
      return 'Models are not loaded.'
  }
})

const keyHint = computed(() => {
  if (!keySet.value) return 'Leave empty for a server that needs none. It is never shown again.'
  if (keyEditing.value) return 'The new key is saved here and never shown again.'
  return 'Removing it does not revoke the key at its provider. Older backups, remote and local, still hold it.'
})

// Only a save that leaves the endpoint alone and the assistant on asks the endpoint anything.
const saveHint = computed(() =>
  ai.settings?.enabled && dirty.value && !endpointDirty.value
    ? 'Sends a short test request to the endpoint.'
    : '',
)

/** No key went with a call that the endpoint answered 401. */
const keyless = computed(() => !keySet.value)
const saveKeyless = computed(() => !keyDirty.value && (!keySet.value || endpointDirty.value))

/**
 * Each action's failure as the one sentence the card shows, in place of an
 * earlier one. A stale form is read again.
 */
function told<A extends unknown[], T>(
  fn: (...args: A) => Promise<T>,
  { saves = false, noKey = () => keyless.value, high = () => highEffort(savedEffort.value) } = {},
) {
  return async (...args: A) => {
    failure.value = ''
    try {
      return await fn(...args)
    } catch (e) {
      if (staleSettings(e)) reseed()
      const text = settingsText(e, { saved: saves, keyless: noKey(), highEffort: high() })
      failure.value = text
      throw new Error(text, { cause: e })
    }
  }
}

const load = useAsync(
  told(async () => {
    await Promise.all([ai.loadSettings(), ai.loadModels()])
  }),
)
onMounted(load.run)

const save = useAsync(
  told(
    async () => {
      const reply = await ai.save({
        enabled: ai.settings?.enabled ?? false,
        endpoint: endpointInput.value.trim(),
        model: model.value.trim(),
        effort: effort.value,
        ...(typedKey.value ? { key: typedKey.value } : {}),
      })
      keyCleared.value = reply.keyCleared === true
      reseed()
    },
    { saves: true, noKey: () => saveKeyless.value, high: () => highEffort(effort.value) },
  ),
)

const toggle = useAsync(
  told(
    async () => {
      await ai.save({
        enabled: enabled.value,
        model: enabled.value ? pickedModel.value : savedModel.value,
        ...(enabled.value && effortDirty.value ? { effort: effort.value } : {}),
      })
      keyCleared.value = false
      tested.value = null
      return true
    },
    { saves: true, high: () => highEffort(effort.value) },
  ),
)

async function setEnabled(on: boolean) {
  enabled.value = on
  if (!(await toggle.run())) enabled.value = ai.settings?.enabled ?? false
}

const toggleReport = useAsync(
  told(
    async () => {
      await ai.save({
        enabled: ai.settings?.enabled ?? false,
        model: savedModel.value,
        report: reportOn.value,
      })
      keyCleared.value = false
      return true
    },
    { saves: true },
  ),
)

async function setReport(on: boolean) {
  reportOn.value = on
  if (!(await toggleReport.run())) reportOn.value = ai.settings?.report === true
}

const toggleLogs = useAsync(
  told(
    async () => {
      await ai.save({
        enabled: ai.settings?.enabled ?? false,
        model: savedModel.value,
        sendLogs: sendLogsOn.value,
      })
      keyCleared.value = false
      return true
    },
    { saves: true },
  ),
)

async function setSendLogs(on: boolean) {
  sendLogsOn.value = on
  if (!(await toggleLogs.run())) sendLogsOn.value = ai.settings?.sendLogs === true
}

const remove = useAsync(
  told(
    async () => {
      await ai.save({ enabled: false, model: savedModel.value, clearKey: true })
      keyCleared.value = false
      keyInput.value = ''
      replacing.value = false
      tested.value = null
    },
    { saves: true },
  ),
)

const removeEndpoint = useAsync(
  told(
    async () => {
      await ai.save({ enabled: false, endpoint: '', model: '' })
      keyCleared.value = false
      reseed()
    },
    { saves: true },
  ),
)

const refresh = useAsync(told(() => ai.refreshModels()))

const MODE_WORDS: Record<Mode, string> = {
  'schema-effort': 'JSON schema',
  'schema-completion-effort': 'JSON schema',
  schema: 'JSON schema',
  object: 'JSON object',
  prompt: 'none',
}
const NO_FORMAT =
  'This endpoint accepts no reply format. Answers rely on the model following instructions and fail more often.'

const test = useAsync(
  told(async () => {
    tested.value = null
    const r = await ai.test()
    tested.value = r.ok
      ? {
          ok: true,
          mode: r.mode,
          text: `The endpoint answered.${r.mode ? ` Reply format: ${MODE_WORDS[r.mode]}.` : ''}`,
        }
      : {
          ok: false,
          text:
            failureText(r.reason ?? '', keyless.value, highEffort(savedEffort.value)) ??
            'The endpoint could not be tested.',
        }
  }),
)

// A result is about the settings as they were tested.
watch([endpointInput, model, effort, keyInput], () => {
  tested.value = null
})

const shownMode = computed(() => (tested.value ? tested.value.mode : ai.settings?.mode))
const formatLine = computed(() =>
  !tested.value && shownMode.value ? `Reply format: ${MODE_WORDS[shownMode.value]}.` : '',
)

async function replace() {
  replacing.value = true
  await nextTick()
  document.getElementById('ai-key')?.focus()
}

// Typing a key over a saved one replaces it, whichever way the field came to take it.
function typeKey(e: Event) {
  keyInput.value = (e.target as HTMLInputElement).value
  if (keySet.value) replacing.value = true
}

function keepKey() {
  replacing.value = false
  keyInput.value = ''
}

const busy = computed(
  () =>
    save.busy.value ||
    toggle.busy.value ||
    remove.busy.value ||
    removeEndpoint.busy.value ||
    toggleReport.busy.value ||
    toggleLogs.busy.value ||
    refresh.busy.value ||
    test.busy.value,
)

const savedUsable = computed(() => savedEndpoint.value !== '' && savedModel.value !== '')
const canLoad = computed(
  () => savedEndpoint.value !== '' && !endpointDirty.value && !keyDirty.value,
)
// An emptied field is no edit to save: Save stays off for it, so the other hints must not send there.
const cleared = computed(() => typedEndpoint.value === '' && savedEndpoint.value !== '')
const TYPE_BACK = 'Type the saved endpoint back first.'
const loadHint = computed(() => {
  if (canLoad.value) return "Asks the endpoint for its models. It sees this router's address."
  if (cleared.value) return TYPE_BACK
  return savedEndpoint.value === '' || endpointDirty.value
    ? 'Save the endpoint first.'
    : 'Save the changes first.'
})
const canTest = computed(() => savedUsable.value && !dirty.value)

// Turning on saves the model that is picked and asks the endpoint, so the endpoint and the key must be the saved ones.
const pickedModel = computed(() => model.value.trim())
const canSwitchOn = computed(
  () =>
    savedEndpoint.value !== '' &&
    pickedModel.value !== '' &&
    !endpointDirty.value &&
    !keyDirty.value,
)
const switchHint = computed(() => {
  if (enabled.value) return ''
  if (cleared.value) return TYPE_BACK
  if (endpointDirty.value || keyDirty.value) return 'Save the changes first.'
  if (savedEndpoint.value === '') return 'Save an endpoint first.'
  if (pickedModel.value === '') return 'Pick a model first.'
  if (modelDirty.value && effortDirty.value)
    return 'Saves the model and the reasoning effort picked here and sends a short test request to the endpoint.'
  if (modelDirty.value)
    return 'Saves the model picked here and sends a short test request to the endpoint.'
  if (effortDirty.value)
    return 'Saves the reasoning effort picked here and sends a short test request to the endpoint.'
  return 'Sends a short test request to the endpoint.'
})
const canSetReport = computed(
  () => reportOn.value || (savedEndpoint.value !== '' && !endpointDirty.value),
)
const reportHint = computed(() => {
  if (!reportOn.value && savedEndpoint.value === '') return 'Save an endpoint first.'
  if (!reportOn.value && endpointDirty.value)
    return cleared.value ? TYPE_BACK : 'Save the changes first.'
  return ai.settings?.enabled ? '' : 'Takes effect while the AI assistant is on.'
})
const canSetLogs = computed(
  () => sendLogsOn.value || (savedEndpoint.value !== '' && !endpointDirty.value),
)
const logsHint = computed(() => {
  if (!sendLogsOn.value && savedEndpoint.value === '') return 'Save an endpoint first.'
  if (!sendLogsOn.value && endpointDirty.value)
    return cleared.value ? TYPE_BACK : 'Save the changes first.'
  return ai.settings?.enabled ? '' : 'Takes effect while the AI assistant is on.'
})
const testHint = computed(() => {
  if (canTest.value) return 'Sends a short test request to the endpoint.'
  if (cleared.value) return TYPE_BACK
  return dirty.value ? 'Save the changes first.' : 'Save an endpoint and a model first.'
})
// The file is there and cannot be read, so the card shows it as not set up and nothing else clears it.
const damaged = computed(() => ai.settings?.damaged === true)
const clearsFile = computed(() => damaged.value && savedEndpoint.value === '')
const removeKeyText = computed(
  () => `${offLead.value}. Older backups still hold the key, so revoke it at its provider too.`,
)
const removeEndpointText = computed(() => {
  if (clearsFile.value) {
    return 'The unreadable settings file is cleared. If it held a key, older backups may still hold it, so revoke it at its provider.'
  }
  const model = savedModel.value !== ''
  const goes =
    model && keySet.value ? 'the model and key go' : model ? 'the model goes' : 'the key goes'
  const lead =
    model || keySet.value ? `${offLead.value}, and ${goes} with it.` : `${offLead.value}.`
  return keySet.value
    ? `${lead} Older backups still hold the key, so revoke it at its provider too.`
    : lead
})
</script>

<template>
  <SectionCard
    title="AI Assistant"
    intro="Drafts firewall entries from a question, explains rules, and keeps the saved key when switched off."
  >
    <template #actions>
      <ToggleRow
        id="ai-enabled"
        :model-value="enabled"
        variant="switch"
        label="Enabled"
        :hint="switchHint"
        aria-label="AI Assistant enabled"
        :disabled="!ai.settings || busy || (!enabled && !canSwitchOn)"
        @update:model-value="setEnabled($event as boolean)"
      />
    </template>

    <div class="space-y-4">
      <p class="max-w-3xl">
        When this is on, each question goes to the endpoint below as you typed it, with this
        router's configuration: zones, interfaces, aliases, schedules, gateways, VPN peers with
        their names and addresses, the firewall and NAT rules, the management ports, and every
        description written on them. The devices this router knows go too, with their names,
        addresses and MAC addresses. Nothing is replaced or hidden, with two exceptions. Passwords,
        keys and tokens in their own fields are never sent; anything typed into a description or the
        question goes as written. Of a list fetched from a URL only the host name is sent. “Show
        what will be sent” shows the exact text first. Whoever runs the endpoint can store and read
        what is sent. The endpoint sees this router's public address, and a key is billed by its
        provider.
      </p>
      <p class="max-w-3xl">
        Explain on a rule, an alias or the system rules sends the same configuration and device
        list, with that rule, that alias or the system rules. The system rules include the reverse
        proxy's access entries, with their descriptions and sources, and each zone's anti-lockout
        source list.
      </p>
      <p class="max-w-3xl">
        Explain on the draft, in the Apply bar, sends the same configuration and device list, with
        what the draft changes against the saved configuration, old values and removed rows
        included, in the names, addresses, ports and descriptions of zones, interfaces, aliases,
        schedules, gateways, VPN peers, rules, NAT and management ports. For every other part, DHCP,
        DNS, notifications, the reverse proxy, cron jobs and sign-in settings among them, only a
        count of how many settings changed in each goes. Ostiole's list of the draft's risks goes
        with it.
      </p>
      <ErrorLine v-if="failure">{{ failure }}</ErrorLine>
      <p v-if="!ai.settings && !load.error.value" class="text-ink-muted">Reading…</p>

      <template v-if="ai.settings">
        <div class="fields fields-card">
          <FormField id="ai-endpoint" label="Endpoint" class="sm:col-span-2">
            <input
              id="ai-endpoint"
              v-model="endpointInput"
              type="text"
              class="input font-mono"
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
              :disabled="busy"
            />
            <p class="text-sm text-ink-muted">
              Up to and including /v1, as in https://api.example.com/v1.
            </p>
            <p class="text-sm text-ink-muted">{{ SELF_SIGNED }}</p>
            <p v-if="typedEndpoint === '' && savedEndpoint" class="text-sm text-ink-muted">
              Use Remove endpoint to clear it.
            </p>
            <AppNotice v-if="plainHttp" kind="warn">
              {{ httpLead }} The key and every question travel unencrypted, to whatever answers at
              this address or on this name. Ostiole allows this only for a private address. Prefer
              the server's address or a host override to a name a device can claim.
            </AppNotice>
            <AppNotice v-if="damaged" kind="warn">
              The settings file could not be read. Remove endpoint clears it, and saving an endpoint
              replaces it.
            </AppNotice>
            <AppNotice v-if="turnsOff" kind="warn">{{ turnsOffText }}</AppNotice>
            <div v-if="savedEndpoint || damaged" class="pt-1">
              <ConfirmButton
                label="Remove endpoint"
                :question="clearsFile ? 'Clear the unreadable settings?' : 'Remove the endpoint?'"
                :description="removeEndpointText"
                :confirm-label="clearsFile ? 'Clear' : 'Remove'"
                :busy="removeEndpoint.busy.value"
                :disabled="busy"
                @confirm="removeEndpoint.run"
              />
            </div>
          </FormField>

          <FormField id="ai-key" label="Key">
            <input
              id="ai-key"
              :type="keyEditing ? 'password' : 'text'"
              class="input font-mono"
              :value="keyEditing ? keyInput : 'A key is saved'"
              :readonly="!keyEditing"
              :disabled="busy"
              autocomplete="new-password"
              spellcheck="false"
              @input="typeKey"
            />
            <p class="text-sm text-ink-muted">{{ keyHint }}</p>
            <div v-if="keySet" class="flex flex-wrap items-center gap-3">
              <ActionButton
                v-if="!keyEditing"
                kind="link"
                label="Replace"
                :disabled="busy"
                @click="replace"
              />
              <ActionButton
                v-else-if="!endpointDirty"
                kind="link"
                label="Keep the saved key"
                :disabled="busy"
                @click="keepKey"
              />
              <ConfirmButton
                label="Remove key"
                question="Remove the key?"
                :description="removeKeyText"
                confirm-label="Remove"
                :busy="remove.busy.value"
                :disabled="busy"
                @confirm="remove.run"
              />
            </div>
            <AppNotice v-if="dropsKey" kind="warn">
              Saving a new endpoint removes the saved key. Type its key here if it needs one.
            </AppNotice>
            <AppNotice v-if="keyCleared" kind="info" role="status">
              The saved key was removed because the endpoint changed.
            </AppNotice>
          </FormField>

          <FormField id="ai-model" label="Model">
            <select v-if="choosing" id="ai-model" v-model="model" class="input" :disabled="busy">
              <option v-if="!model" value="" disabled>Choose a model</option>
              <option v-for="o in options" :key="o.id" :value="o.id">
                {{ o.label }}
              </option>
            </select>
            <input
              v-else
              id="ai-model"
              v-model="model"
              type="text"
              class="input font-mono"
              autocomplete="off"
              autocapitalize="off"
              spellcheck="false"
              :disabled="busy"
            />
            <p class="text-sm text-ink-muted">{{ modelHint }}</p>
            <p v-if="skipped" class="text-sm text-ink-muted">{{ skipped }}</p>
            <p v-if="cutShort" class="text-sm text-ink-muted">
              The list was cut short. Type the name of a model that is not shown.
            </p>
            <ActionButton
              v-if="listed && !typingModel"
              kind="link"
              label="Type a name instead"
              :disabled="busy"
              @click="typingModel = true"
            />
            <ActionButton
              v-else-if="listed"
              kind="link"
              label="Choose from the list"
              :disabled="busy"
              @click="typingModel = false"
            />
            <div class="space-y-1 pt-2">
              <ActionButton
                label="Load models"
                busy-label="Loading…"
                :busy="refresh.busy.value"
                :disabled="busy || !canLoad"
                @click="refresh.run"
              />
              <p class="text-sm text-ink-muted">{{ loadHint }}</p>
            </div>
          </FormField>

          <FormField
            id="ai-effort"
            label="Reasoning effort"
            hint="Higher effort is slower and costs more."
          >
            <select id="ai-effort" v-model="effort" class="input" :disabled="busy">
              <option value="default">Endpoint default</option>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
            </select>
          </FormField>
        </div>

        <div class="max-w-2xl space-y-1">
          <ActionButton
            label="Test"
            busy-label="Testing…"
            :busy="test.busy.value"
            :disabled="busy || !canTest"
            @click="test.run"
          />
          <p class="text-sm text-ink-muted">{{ testHint }}</p>
          <p
            v-if="tested"
            role="status"
            class="text-sm"
            :class="tested.ok ? 'text-ok' : 'text-bad'"
          >
            {{ tested.text }}
          </p>
          <p v-else-if="formatLine" class="text-sm text-ink-muted">
            {{ formatLine }}
          </p>
          <p v-if="shownMode === 'prompt'" class="text-sm text-ink-muted">
            {{ NO_FORMAT }}
          </p>
        </div>

        <div class="flex max-w-2xl flex-wrap items-center justify-end gap-3 pt-2">
          <p v-if="saveHint" class="text-sm text-ink-muted">{{ saveHint }}</p>
          <ActionButton
            kind="primary"
            label="Save"
            busy-label="Saving…"
            :busy="save.busy.value"
            :disabled="busy || !dirty || typedEndpoint === ''"
            @click="save.run"
          />
        </div>
      </template>

      <fieldset v-if="ai.settings" class="field-group max-w-3xl">
        <legend>Status reports</legend>
        <ToggleRow
          id="ai-report"
          :model-value="reportOn"
          label="Summarise status reports"
          :hint="reportHint"
          :disabled="busy || !canSetReport"
          @update:model-value="setReport($event as boolean)"
        />
        <p class="text-sm">
          When this is on, each daily status report, and each report you ask to have summarised on
          the Dashboard, also goes to the endpoint, as the Dashboard shows it: counts, times and
          events with the names of uplinks, interfaces, zones, sites, address lists and blocklists,
          backup jobs, drives and certificates, the addresses of WAF clients, and each device first
          seen by its name, or its address when it has none, or its MAC address or DHCP DUID when it
          has neither. Nothing is replaced or hidden. An email or webhook notice carries the summary
          as written, so it may name devices and WAF clients.
        </p>
        <p class="text-sm">
          Never sent: this router's name, drive models, account names, passwords and keys, error
          messages, log text and version numbers.
        </p>
        <p class="text-sm">
          Ostiole cannot know what the endpoint keeps: whoever runs it can store and read what is
          sent.
        </p>
        <p class="text-sm">
          If the endpoint does not answer, the report goes out without a summary. Removing the key
          or changing the endpoint turns this off.
        </p>
      </fieldset>

      <fieldset v-if="ai.settings" class="field-group max-w-3xl">
        <legend>Firewall log</legend>
        <ToggleRow
          id="ai-send-logs"
          :model-value="sendLogsOn"
          label="Send firewall log lines"
          :hint="logsHint"
          :disabled="busy || !canSetLogs"
          @update:model-value="setSendLogs($event as boolean)"
        />
        <p class="text-sm">
          When this is on, pressing Explain in the “Why was this blocked” dialog of a firewall log
          line sends that line to the endpoint as the Log page shows it: the time, both addresses,
          the ports, the protocol, the interfaces, and which rule or built-in check matched.
          Addresses of outside hosts and of your devices go as they are. This router's configuration
          goes with it, as for a question. Nothing is sent until someone presses Explain in that
          dialog. Only lines still in memory can be explained. Whoever runs the endpoint can store
          and read what is sent.
        </p>
        <p class="text-sm">Removing the key or changing the endpoint turns this off.</p>
      </fieldset>

      <p class="max-w-3xl text-sm text-ink-muted">
        These settings save at once, outside Apply and History. A backup made without “Leave secrets
        out” holds the key.
      </p>
    </div>
  </SectionCard>
</template>
