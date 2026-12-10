<script setup lang="ts">
import { computed, nextTick, onMounted, ref, watch } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import ConfirmButton from '@/components/ConfirmButton.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import FormField from '@/components/FormField.vue'
import SectionCard from '@/components/SectionCard.vue'
import ToggleRow from '@/components/ToggleRow.vue'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/async'
import { formatWhen } from '@/lib/format'
import type { AiModel, AiSettingsRequest } from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'

const ai = useAiStore()

const form = ref({ enabled: false, model: '' })
const keyInput = ref('')
const replacing = ref(false)
const tested = ref<{ ok: boolean; text: string } | null>(null)

watch(
  () => ai.settings,
  (s, was) => {
    if (!s) return
    const keepModel = was && form.value.model !== was.model
    form.value = { enabled: s.enabled, model: keepModel ? form.value.model : s.model }
  },
  { immediate: true },
)

const keySet = computed(() => ai.settings?.keySet === true)
const keyEditing = computed(() => !keySet.value || replacing.value)
const typedKey = computed(() => keyInput.value.trim())
const loaded = computed(() => (ai.models?.models ?? []).length > 0)

const load = useAsync(async () => {
  await Promise.all([ai.loadSettings(), ai.loadModels()])
})
onMounted(load.run)

const price = (n: number) => `$${n.toFixed(2)}`

function modelLabel(m: AiModel) {
  const prices =
    m.inPerM > 0 || m.outPerM > 0
      ? ` · ${price(m.inPerM)} in, ${price(m.outPerM)} out per million tokens`
      : ''
  return `${m.id}${m.default ? ' (default)' : ''}${prices}`
}

const options = computed(() => {
  const list = ai.models?.models ?? []
  const rows = list.map((m) => ({ id: m.id, label: modelLabel(m) }))
  if (form.value.model && !rows.some((r) => r.id === form.value.model)) {
    rows.unshift({ id: form.value.model, label: form.value.model })
  }
  return rows
})

const modelHint = computed(() =>
  loaded.value ? `Loaded ${formatWhen(ai.models?.fetchedAt)}.` : 'Models are not loaded.',
)

const REFUSED: Record<string, string> = {
  deprecated: 'DeepInfra no longer offers this model for this use. Choose another.',
  notZdr:
    "This model is not covered by DeepInfra's zero-retention promise, or its vendor is not allowed. Choose another.",
}
const modelRefused = computed(() => REFUSED[ai.settings?.modelState ?? ''] ?? '')

const keyHint = computed(() => {
  if (!keySet.value) return 'Turning this on needs a saved key. It is never shown again.'
  if (replacing.value) return 'The new key is saved here and never shown again.'
  return 'Removing it does not revoke the key at DeepInfra. Older backups, remote and local, still hold it.'
})

const dirty = computed(() => typedKey.value !== '' || form.value.model !== ai.settings?.model)

const saveCalls = computed(() => {
  if (!ai.settings?.enabled) return ''
  const key = typedKey.value !== ''
  const model = form.value.model !== ai.settings?.model
  if (key && model) return 'Checks the key and the model with DeepInfra.'
  if (key) return 'Checks the key with DeepInfra.'
  if (model) return 'Checks the model with DeepInfra.'
  return ''
})

function settled() {
  keyInput.value = ''
  replacing.value = false
  tested.value = null
}

const save = useAsync(async () => {
  const body: AiSettingsRequest = {
    enabled: ai.settings?.enabled ?? false,
    model: form.value.model,
  }
  if (typedKey.value) body.key = typedKey.value
  await ai.save(body)
  form.value.model = ai.settings?.model ?? form.value.model
  settled()
})

const toggle = useAsync(async () => {
  await ai.save({ enabled: form.value.enabled, model: ai.settings?.model ?? '' })
  return true
})

async function setEnabled(on: boolean) {
  form.value.enabled = on
  if (!(await toggle.run())) form.value.enabled = ai.settings?.enabled ?? false
}

const remove = useAsync(async () => {
  await ai.save({ enabled: false, model: ai.settings?.model ?? '', clearKey: true })
  settled()
})

const refresh = useAsync(() => ai.refreshModels())

const TEST_TEXT: Record<string, string> = {
  format: 'This is not the shape of a DeepInfra key.',
  no_key: 'No key is saved to test.',
  auth: 'DeepInfra refused this key.',
  quota: 'DeepInfra says this account is out of credit.',
  upstream: 'DeepInfra could not be reached.',
  timeout: 'DeepInfra did not answer in time.',
  canceled: 'The check was cancelled.',
}

const test = useAsync(async () => {
  tested.value = null
  const r = await api.ai.testKey(typedKey.value)
  tested.value = r.ok
    ? { ok: true, text: 'DeepInfra accepts this key.' }
    : { ok: false, text: TEST_TEXT[r.reason ?? ''] ?? 'The key could not be checked.' }
})

async function replace() {
  replacing.value = true
  await nextTick()
  document.getElementById('ai-key')?.focus()
}

function typeKey(e: Event) {
  keyInput.value = (e.target as HTMLInputElement).value
  tested.value = null
}

function keepKey() {
  replacing.value = false
  keyInput.value = ''
  tested.value = null
}

const busy = computed(
  () =>
    save.busy.value ||
    toggle.busy.value ||
    remove.busy.value ||
    refresh.busy.value ||
    test.busy.value,
)
const error = computed(
  () =>
    save.error.value ||
    toggle.error.value ||
    remove.error.value ||
    refresh.error.value ||
    test.error.value ||
    load.error.value,
)
const canSwitch = computed(() => ai.settings !== null && keySet.value)
</script>

<template>
  <SectionCard
    title="AI assistant"
    intro="Drafts firewall entries from a question, and keeps the saved key when switched off."
  >
    <template #actions>
      <ToggleRow
        id="ai-enabled"
        :model-value="form.enabled"
        variant="switch"
        label="Enabled"
        aria-label="AI assistant enabled"
        :disabled="!canSwitch || busy"
        @update:model-value="setEnabled($event as boolean)"
      />
    </template>

    <div class="space-y-4">
      <p class="max-w-3xl">
        When this is on, each question is sent to DeepInfra with a list of this router's zones,
        devices, aliases and rules. Names and addresses are replaced with stand-ins first. Of the
        words you type, only common English words, firewall terms and product names are sent. Every
        other word is replaced with a stand-in, and so is any word that is part of a name on this
        router. Questions in other languages are mostly withheld and get poor answers. “Show what
        will be sent” shows the exact text first. DeepInfra sees this router's public address and
        bills your key.
      </p>
      <p class="max-w-3xl text-sm text-ink-muted">
        Turning the assistant on checks the key and the model with DeepInfra.
      </p>
      <ErrorLine v-if="error">{{ error }}</ErrorLine>
      <p v-if="!ai.settings && !load.error.value" class="text-ink-muted">Reading…</p>

      <template v-if="ai.settings">
        <div class="fields fields-card">
          <FormField id="ai-key" label="DeepInfra key">
            <input
              id="ai-key"
              :type="keyEditing ? 'password' : 'text'"
              class="input font-mono"
              :value="keyEditing ? keyInput : 'A key is saved'"
              :readonly="!keyEditing"
              autocomplete="new-password"
              spellcheck="false"
              @input="typeKey"
            />
            <p class="text-sm text-ink-muted">{{ keyHint }}</p>
            <div v-if="keySet" class="flex flex-wrap items-center gap-3">
              <ActionButton
                v-if="!replacing"
                kind="link"
                label="Replace"
                :disabled="busy"
                @click="replace"
              />
              <ActionButton
                v-else
                kind="link"
                label="Keep the saved key"
                :disabled="busy"
                @click="keepKey"
              />
              <ConfirmButton
                label="Remove key"
                question="Remove the key?"
                description="The AI assistant turns off. Older backups still hold the key, so revoke it at DeepInfra too."
                confirm-label="Remove"
                :busy="remove.busy.value"
                :disabled="busy"
                @confirm="remove.run"
              />
            </div>
            <div class="space-y-1 pt-2">
              <ActionButton
                label="Test key"
                busy-label="Testing…"
                :busy="test.busy.value"
                :disabled="busy || (!keySet && typedKey === '')"
                @click="test.run"
              />
              <p class="text-sm text-ink-muted">Checks the key with DeepInfra.</p>
              <p
                v-if="tested"
                role="status"
                class="text-sm"
                :class="tested.ok ? 'text-ok' : 'text-bad'"
              >
                {{ tested.text }}
              </p>
            </div>
          </FormField>

          <FormField id="ai-model" label="Model">
            <select id="ai-model" v-model="form.model" class="input" :disabled="!loaded || busy">
              <option v-for="o in options" :key="o.id" :value="o.id">{{ o.label }}</option>
            </select>
            <p class="text-sm text-ink-muted">{{ modelHint }}</p>
            <ErrorLine v-if="modelRefused">{{ modelRefused }}</ErrorLine>
            <p
              v-else-if="ai.settings.inPerM !== undefined || ai.settings.outPerM !== undefined"
              class="text-sm text-ink-muted"
            >
              {{ price(ai.settings.inPerM ?? 0) }} in, {{ price(ai.settings.outPerM ?? 0) }} out per
              million tokens.
            </p>
            <div class="space-y-1 pt-2">
              <ActionButton
                label="Load models"
                busy-label="Loading…"
                :busy="refresh.busy.value"
                :disabled="busy || !keySet"
                @click="refresh.run"
              />
              <p class="text-sm text-ink-muted">
                {{
                  keySet
                    ? "Asks DeepInfra for its model list. DeepInfra sees this router's public address."
                    : 'Save a key first.'
                }}
              </p>
            </div>
          </FormField>
        </div>

        <div class="flex max-w-2xl flex-wrap items-center justify-end gap-3 pt-2">
          <p v-if="saveCalls" class="text-sm text-ink-muted">{{ saveCalls }}</p>
          <ActionButton
            kind="primary"
            label="Save"
            busy-label="Saving…"
            :busy="save.busy.value"
            :disabled="busy || !dirty"
            @click="save.run"
          />
        </div>
      </template>

      <p class="max-w-3xl text-sm text-ink-muted">
        These settings save at once, outside Apply and History. A backup made without “Leave secrets
        out” holds the key.
      </p>
    </div>
  </SectionCard>
</template>
