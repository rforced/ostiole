<script setup lang="ts">
import { ref, watch } from 'vue'
import type { PropType } from 'vue'

import AppDialog from '@/components/AppDialog.vue'
import FormField from '@/components/FormField.vue'
import ToggleRow from '@/components/ToggleRow.vue'
import { newId } from '@/lib/ids'
import { parseList } from '@/lib/lists'
import type { PortForward, Protocol, Tier } from '@/lib/types.gen'
import { PRIORITY_HINT, TIERS, UNSET_LABEL, tierOption } from '@/lib/tiers'
import { useConfigStore } from '@/stores/config'

const props = defineProps({
  forward: { type: Object as PropType<PortForward | null>, default: null },
  prefill: { type: Object as PropType<PortForward | null>, default: null },
})
const open = defineModel('open', { type: Boolean, default: false })
const emit = defineEmits<{ saved: [forward: PortForward] }>()

interface ForwardForm {
  id: string
  description: string
  enabled: boolean
  zone: string
  protocol: Protocol | ''
  ports: string
  target: string
  targetPort: string
  reflection: boolean
  priority: Tier | ''
}

const config = useConfigStore()
const form = ref<ForwardForm>(blank())

function blank(): ForwardForm {
  const external = config.zones.find((z) => z.external)?.name ?? config.zones[0]?.name ?? ''
  return {
    id: '',
    description: '',
    enabled: true,
    zone: external,
    protocol: 'tcp',
    ports: '',
    target: '',
    targetPort: '',
    reflection: false,
    priority: '',
  }
}

watch(
  () => [open.value, props.forward, props.prefill],
  () => {
    if (!open.value) return
    const f = props.forward ?? props.prefill
    form.value = f
      ? {
          ...blank(),
          ...f,
          id: props.forward ? f.id : '',
          ports: (f.ports ?? []).join(', '),
          targetPort: f.targetPort ?? '',
          priority: f.priority ?? '',
        }
      : blank()
  },
  { immediate: true },
)

function save() {
  const f = form.value
  const out: PortForward = {
    id: f.id || newId('pf'),
    enabled: f.enabled,
    zone: f.zone,
    protocol: f.protocol,
    ports: parseList(f.ports),
    target: f.target.trim(),
  }
  if (f.description) out.description = f.description
  if (f.targetPort) out.targetPort = String(f.targetPort).trim()
  if (f.reflection) out.reflection = true
  if (f.priority) out.priority = f.priority
  config.upsertPortForward(out)
  emit('saved', out)
  open.value = false
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="forward ? `Port Forward ${forward.id}` : 'Add Port Forward'"
    description="Forwarded traffic is allowed without a rule of its own."
  >
    <form id="port-forward-form" class="space-y-4" @submit.prevent="save">
      <FormField id="pf-desc" label="Description">
        <input id="pf-desc" v-model="form.description" class="input" />
      </FormField>
      <div class="fields">
        <FormField id="pf-zone" label="Arriving in zone">
          <select id="pf-zone" v-model="form.zone" class="input" required>
            <option v-for="z in config.zones" :key="z.name" :value="z.name">{{ z.name }}</option>
          </select>
        </FormField>
        <FormField id="pf-proto" label="Protocol">
          <select id="pf-proto" v-model="form.protocol" class="input">
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="tcp+udp">TCP + UDP</option>
          </select>
        </FormField>
        <FormField id="pf-ports" label="Ports" hint="One port or a range: 443, 27015-27020.">
          <input
            id="pf-ports"
            v-model="form.ports"
            class="input font-mono"
            required
            spellcheck="false"
          />
        </FormField>
        <FormField id="pf-target" label="Target address">
          <input
            id="pf-target"
            v-model="form.target"
            class="input font-mono"
            required
            spellcheck="false"
          />
        </FormField>
        <FormField id="pf-tport" label="Target port" hint="Empty keeps the original port.">
          <input
            id="pf-tport"
            v-model="form.targetPort"
            class="input w-32 font-mono max-sm:w-full"
            spellcheck="false"
          />
        </FormField>
        <FormField
          v-if="config.shapedInterfaces.length"
          id="pf-priority"
          label="Priority"
          :hint="PRIORITY_HINT"
        >
          <select id="pf-priority" v-model="form.priority" class="input">
            <option value="">{{ UNSET_LABEL }}</option>
            <option v-for="t in TIERS" :key="t.value" :value="t.value">
              {{ tierOption(t) }}
            </option>
          </select>
        </FormField>
      </div>
      <ToggleRow
        v-model="form.reflection"
        label="NAT reflection"
        hint="Inside hosts reach the target by the outside address too."
      />
      <ToggleRow v-model="form.enabled" label="Enabled" />
    </form>
    <template #footer>
      <button type="button" class="btn-secondary" @click="open = false">Cancel</button>
      <button type="submit" form="port-forward-form" class="btn-primary">Save to draft</button>
    </template>
  </AppDialog>
</template>
