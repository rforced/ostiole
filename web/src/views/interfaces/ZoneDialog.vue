<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { PropType } from 'vue'

import AppDialog from '@/components/AppDialog.vue'
import AppNotice from '@/components/AppNotice.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import FormField from '@/components/FormField.vue'
import ToggleRow from '@/components/ToggleRow.vue'
import { nameProblem } from '@/lib/names'
import type { AntiLockout, Zone } from '@/lib/types.gen'
import { ADMIN_ONLY, adminOnly, useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'

const props = defineProps({
  zone: { type: Object as PropType<Zone | null>, default: null },
})
const open = defineModel('open', { type: Boolean, default: false })

const auth = useAuthStore()
const config = useConfigStore()
/** The zone as the dialog edits it: a tick and a line of sources, not the block. */
type ZoneForm = Omit<Zone, 'antiLockout'> & { antiLockout: boolean; sources: string }

const form = ref<ZoneForm>(blank())
// Anti-lockout is kept by zone name, so renaming such a zone changes it.
const nameLocked = computed(() => !auth.isAdmin && config.antiLockoutOn(props.zone ?? undefined))
/** Interfaces in this zone whose private-source block would run ahead of anti-lockout. */
const privateBlocked = computed(() => {
  const zone = props.zone?.name || form.value.name.trim()
  if (!zone) return []
  return config.interfaces.filter((i) => i.zone === zone && i.blockPrivate).map((i) => i.name)
})
const error = ref('')

function blank(): ZoneForm {
  return {
    name: '',
    description: '',
    external: false,
    antiLockout: false,
    sources: '',
    dropSilently: false,
    logDrops: false,
  }
}

function load(zone: Zone | null): ZoneForm {
  const { antiLockout, ...rest } = zone ?? {}
  return {
    ...blank(),
    ...rest,
    antiLockout: antiLockout?.enabled === true,
    sources: (antiLockout?.sources ?? []).join(', '),
  }
}

function sourceList(text: string) {
  return text.split(/[\s,]+/).filter(Boolean)
}

watch(
  () => [open.value, props.zone],
  () => {
    if (open.value) form.value = load(props.zone)
    error.value = ''
  },
  { immediate: true },
)

function save() {
  error.value = ''
  const name = form.value.name.trim()
  error.value = nameProblem('name', name)
  if (error.value) return
  const previous = props.zone?.name ?? name
  if (name !== props.zone?.name && config.zones.some((z) => z.name === name)) {
    error.value = `Zone ${name} already exists.`
    return
  }
  const { antiLockout, sources, ...rest } = form.value
  const out: Zone = { ...rest, name }
  for (const k of ['description'] as const) if (!out[k]) delete out[k]
  for (const k of ['external', 'logDrops', 'dropSilently'] as const) if (!out[k]) delete out[k]
  // A change to the block is an admin's, so anyone else writes it back as it was.
  const was = props.zone?.antiLockout
  if (!auth.isAdmin) {
    if (was) out.antiLockout = was
  } else if (antiLockout) {
    const block: AntiLockout = { ...was, enabled: true }
    const list = sourceList(sources)
    if (list.length) block.sources = list
    else delete block.sources
    out.antiLockout = block
  }
  config.upsertZone(out, previous)
  open.value = false
}
</script>

<template>
  <AppDialog v-model:open="open" :title="zone ? `Zone ${zone.name}` : 'Add Zone'">
    <form id="zone-form" class="space-y-4" @submit.prevent="save">
      <div class="fields">
        <FormField
          id="zone-name"
          label="Name"
          :hint="
            nameLocked && auth.isOperator ? adminOnly('rename', 'a zone with anti-lockout') : ''
          "
        >
          <input
            id="zone-name"
            v-model="form.name"
            :disabled="nameLocked"
            class="input font-mono"
            autocapitalize="none"
            spellcheck="false"
            required
          />
        </FormField>
        <FormField id="zone-desc" label="Description">
          <input id="zone-desc" v-model="form.description" class="input" />
        </FormField>
      </div>
      <div class="space-y-2 text-sm">
        <ToggleRow
          v-model="form.external"
          label="External"
          hint="IPv4 leaving it is masqueraded when outbound NAT is automatic. Traffic no rule allows is dropped without an answer."
        />
        <ToggleRow
          v-model="form.antiLockout"
          label="Anti-lockout"
          :hint="
            auth.isOperator
              ? ADMIN_ONLY
              : 'The management ports are always reachable from this zone.'
          "
          :disabled="!auth.isAdmin"
        />
        <FormField
          v-if="form.antiLockout"
          id="zone-sources"
          label="Management sources"
          hint="Addresses or networks that may reach the web UI and SSH from this zone. Empty means any address."
        >
          <input
            id="zone-sources"
            v-model="form.sources"
            :disabled="!auth.isAdmin"
            class="input font-mono"
            placeholder="Any address"
            autocapitalize="none"
            spellcheck="false"
          />
        </FormField>
        <AppNotice v-if="form.antiLockout && privateBlocked.length">
          Blocking private sources is on for {{ privateBlocked.join(', ') }} and runs ahead of
          anti-lockout, so management from a private upstream will be dropped.
        </AppNotice>
        <ToggleRow
          v-if="!form.external"
          v-model="form.dropSilently"
          label="Drop silently"
          hint="A device whose traffic no rule allows waits for a timeout instead of being refused at once."
        />
        <ToggleRow
          v-model="form.logDrops"
          label="Log drops"
          hint="Every packet this router blocks in this zone is logged: the ones no rule matched, and the ones it refused on its own."
        />
      </div>
      <ErrorLine v-if="error" class="text-sm">{{ error }}</ErrorLine>
    </form>
    <template #footer>
      <button type="button" class="btn-secondary" @click="open = false">Cancel</button>
      <button type="submit" form="zone-form" class="btn-primary">Save to draft</button>
    </template>
  </AppDialog>
</template>
