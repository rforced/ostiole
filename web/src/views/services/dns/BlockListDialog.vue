<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { PropType } from 'vue'

import AppDialog from '@/components/AppDialog.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import FormField from '@/components/FormField.vue'
import ToggleRow from '@/components/ToggleRow.vue'
import { api } from '@/lib/api'
import { errorMessage } from '@/lib/async'
import { formatCount } from '@/lib/format'
import { nameProblem } from '@/lib/names'
import type { AIService, BlockList, CatalogEntry, ListFormat } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'
import AIServicePicker from '@/views/services/dns/AIServicePicker.vue'

const props = defineProps({
  list: { type: Object as PropType<BlockList | null>, default: null },
  /** The AI services this release knows; null while they are read. */
  services: { type: Array as PropType<AIService[] | null>, default: null },
  servicesError: { type: String, default: '' },
})
const open = defineModel('open', { type: Boolean, default: false })

const config = useConfigStore()
const form = ref(blank())
const error = ref('')
interface BlockListForm {
  name: string
  description: string
  url: string
  format: ListFormat | ''
  refreshHours: number | ''
  enabled: boolean
  aiServices: string[]
}

/** The menu's value for a list of AI services, which no catalog name can take. */
const AI_PICK = ':ai-services'
/** Whether the list holds AI services rather than names fetched or loaded. */
const ai = ref(false)

const catalog = ref<CatalogEntry[]>([])
/** Why the published lists did not load; the form still works without them. */
const catalogError = ref('')
const chosen = ref('')

function blank(): BlockListForm {
  return {
    name: '',
    description: '',
    url: '',
    format: '',
    refreshHours: '',
    enabled: true,
    aiServices: [],
  }
}

/** The published lists on offer, grouped so the menu reads sensibly. */
const grouped = computed(() => {
  const out = new Map<string, CatalogEntry[]>()
  for (const e of catalog.value) {
    const group = out.get(e.category) ?? []
    group.push(e)
    out.set(e.category, group)
  }
  return [...out.entries()]
})

watch(
  () => [open.value, props.list],
  async () => {
    if (!open.value) return
    error.value = ''
    chosen.value = ''
    const l = props.list
    form.value = l ? { ...blank(), ...l, aiServices: [...(l.aiServices ?? [])] } : blank()
    ai.value = Boolean(l?.aiServices?.length)
    if (!catalog.value.length) {
      try {
        catalog.value = await api.blocking.catalog()
        catalogError.value = ''
      } catch (e) {
        catalog.value = []
        catalogError.value = errorMessage(e)
      }
    }
  },
  { immediate: true },
)

/** The first of base, base_2, base_3 that no list has. */
function freeName(base: string) {
  const taken = new Set(config.blockLists.map((l) => l.name))
  let name = base
  for (let n = 2; taken.has(name); n++) name = `${base}_${n}`
  return name
}

/** The list's services as saved, whose order a box put back returns to. */
const savedServices = computed(
  () =>
    config.saved?.blocking?.lists?.find((l) => l.name === props.list?.name)?.aiServices ??
    props.list?.aiServices ??
    [],
)

/** Picking a published list fills the form in; everything stays editable. */
function pick(name: string) {
  if (!name) {
    if (ai.value) {
      ai.value = false
      form.value = blank()
    }
    return
  }
  if (name === AI_PICK) {
    ai.value = true
    form.value = { ...form.value, name: freeName('ai_services'), description: 'AI services' }
    return
  }
  const e = catalog.value.find((c) => c.name === name)
  if (!e) return
  ai.value = false
  form.value = {
    ...form.value,
    name: e.name,
    description: e.title,
    url: e.url,
    format: e.format === 'auto' ? '' : e.format,
  }
}

function save() {
  error.value = ''
  const name = form.value.name.trim()
  error.value = nameProblem('name', name)
  if (error.value) return
  const previous = props.list?.name ?? name
  if (name !== props.list?.name && config.blockLists.some((l) => l.name === name)) {
    error.value = `A list called ${name} already exists.`
    return
  }
  if (ai.value) {
    if (!form.value.aiServices.length) {
      error.value = 'Tick at least one AI service.'
      return
    }
    const out: BlockList = { name, enabled: form.value.enabled }
    if (form.value.description) out.description = form.value.description
    out.aiServices = [...form.value.aiServices]
    config.upsertBlockList(out, previous)
    open.value = false
    return
  }
  const url = form.value.url.trim()
  if (url && !/^https?:\/\//i.test(url)) {
    error.value = 'The URL has to start with http:// or https://.'
    return
  }
  const out: BlockList = { name, enabled: form.value.enabled }
  if (form.value.description) out.description = form.value.description
  if (url) out.url = url
  if (form.value.format) out.format = form.value.format
  if (url && Number(form.value.refreshHours) > 0) out.refreshHours = Number(form.value.refreshHours)
  config.upsertBlockList(out, previous)
  open.value = false
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="list ? `List ${list.name}` : 'Add Block List'"
    :description="
      ai
        ? 'The names come with each release of Ostiole and change only with an update.'
        : 'Fetched on a schedule and cached on this router.'
    "
  >
    <form id="block-list-form" class="space-y-4" @submit.prevent="save">
      <FormField
        v-if="!list"
        id="bl-catalog"
        label="Start from a published list"
        hint="Picking one fills the form in. Everything stays editable."
      >
        <select
          id="bl-catalog"
          v-model="chosen"
          class="input"
          @change="pick(($event.target as HTMLSelectElement).value)"
        >
          <option value="">Choose</option>
          <optgroup label="Built in">
            <option :value="AI_PICK">AI services, picked by name</option>
          </optgroup>
          <optgroup v-for="[category, entries] in grouped" :key="category" :label="category">
            <option v-for="e in entries" :key="e.name" :value="e.name">
              {{ e.title }}, about {{ formatCount(e.names) }} names
            </option>
          </optgroup>
        </select>
        <p v-if="catalogError" class="text-sm text-bad">
          The published lists did not load: {{ catalogError }}
        </p>
      </FormField>

      <div class="fields">
        <FormField id="bl-name" label="Name">
          <input
            id="bl-name"
            v-model="form.name"
            class="input font-mono"
            autocapitalize="none"
            spellcheck="false"
            required
          />
        </FormField>
        <FormField
          v-if="!ai"
          id="bl-format"
          label="Written as"
          hint="Leave on automatic unless it is read wrongly."
        >
          <select id="bl-format" v-model="form.format" class="input">
            <option value="">Work it out</option>
            <option value="hosts">Hosts file (0.0.0.0 example.com)</option>
            <option value="domains">One name per line</option>
            <option value="adblock">Adblock rules (||example.com^)</option>
            <option value="dnsmasq">dnsmasq (local=/example.com/)</option>
            <option value="unbound">unbound local zones</option>
          </select>
        </FormField>
      </div>

      <FormField id="bl-desc" label="Description">
        <input id="bl-desc" v-model="form.description" class="input" />
      </FormField>

      <div v-if="ai">
        <ErrorLine v-if="servicesError" class="text-sm">
          The AI services did not load: {{ servicesError }}
        </ErrorLine>
        <p v-else-if="!services" class="text-ink-muted">Reading…</p>
        <AIServicePicker
          v-else
          v-model="form.aiServices"
          :services="services"
          :saved="savedServices"
        />
      </div>

      <FormField
        v-if="!ai"
        id="bl-url"
        label="Fetch from"
        hint="Empty: a list loaded by hand. Plain http only from inside the network."
      >
        <input id="bl-url" v-model="form.url" class="input font-mono" spellcheck="false" />
      </FormField>

      <div v-if="!ai" class="fields">
        <FormField
          v-if="form.url"
          id="bl-refresh"
          label="Refresh every (hours)"
          hint="24 is the default, 1 at least."
        >
          <input
            id="bl-refresh"
            v-model.number="form.refreshHours"
            type="number"
            min="1"
            max="720"
            placeholder="24"
            class="input w-32 font-mono max-sm:w-full"
          />
        </FormField>
      </div>
      <ToggleRow
        id="bl-enabled"
        v-model="form.enabled"
        label="Use this list"
        hint="Merged into what this router blocks."
      />

      <ErrorLine v-if="error" class="text-sm">{{ error }}</ErrorLine>
    </form>
    <template #footer>
      <button type="button" class="btn-secondary" @click="open = false">Cancel</button>
      <button type="submit" form="block-list-form" class="btn-primary">Save to draft</button>
    </template>
  </AppDialog>
</template>
