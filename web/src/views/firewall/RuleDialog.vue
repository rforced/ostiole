<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { PropType } from 'vue'

import AppDialog from '@/components/AppDialog.vue'
import FormField from '@/components/FormField.vue'
import ToggleRow from '@/components/ToggleRow.vue'
import { newId } from '@/lib/ids'
import { joinList, parseList } from '@/lib/lists'
import type { Action, Endpoint, Protocol, RateUnit, Rule, Tier } from '@/lib/types.gen'
import { PRIORITY_HINT, TIERS, UNSET_LABEL, tierOption } from '@/lib/tiers'
import { useConfigStore } from '@/stores/config'
import EndpointFields from '@/views/firewall/EndpointFields.vue'

interface EndpointForm {
  mode: 'any' | 'zone' | 'addresses' | 'alias' | 'peer' | 'self'
  zone: string
  addresses: string
  alias: string
  peer: string
  notAddresses: boolean
  portMode: 'any' | 'ports' | 'alias'
  ports: string
  portAlias: string
  notPorts: boolean
}

interface RuleForm {
  id: string
  description: string
  enabled: boolean
  zone: string
  action: Action | ''
  protocol: Protocol | ''
  log: boolean
  schedule: string
  gateway: string
  priority: Tier | ''
  limited: boolean
  limitRate: number
  limitUnit: RateUnit
  limitBurst: number
  limitPerSource: boolean
  source: EndpointForm
  destination: EndpointForm
}

const props = defineProps({
  rule: { type: Object as PropType<Rule | null>, default: null },
  prefill: { type: Object as PropType<Rule | null>, default: null },
  /** Where a prefilled rule goes: 'top', a rule id to follow, or empty for the end. */
  placeAfter: { type: String, default: '' },
  zone: { type: String, required: true },
})
const open = defineModel('open', { type: Boolean, default: false })
const emit = defineEmits<{ saved: [rule: Rule] }>()

const config = useConfigStore()
const form = ref<RuleForm>(blank())
const zoneName = computed(() => (!props.rule && props.prefill?.zone) || props.zone)

function endpointForm(ep: Endpoint = {}, destZone = ''): EndpointForm {
  return {
    mode: ep.self
      ? 'self'
      : ep.alias
        ? 'alias'
        : ep.peer
          ? 'peer'
          : ep.addresses?.length
            ? 'addresses'
            : destZone
              ? 'zone'
              : 'any',
    zone: destZone,
    addresses: joinList(ep.addresses),
    alias: ep.alias ?? '',
    peer: ep.peer ?? '',
    notAddresses: Boolean(ep.notAddresses),
    portMode: ep.portAlias ? 'alias' : ep.ports?.length ? 'ports' : 'any',
    ports: (ep.ports ?? []).join(', '),
    portAlias: ep.portAlias ?? '',
    notPorts: Boolean(ep.notPorts),
  }
}

function blank(): RuleForm {
  return {
    id: '',
    description: '',
    enabled: true,
    zone: props.zone,
    action: 'accept',
    protocol: 'any',
    log: false,
    schedule: '',
    gateway: '',
    priority: '',
    limited: false,
    limitRate: 20,
    limitUnit: 'minute',
    limitBurst: 10,
    limitPerSource: true,
    source: endpointForm(),
    destination: endpointForm(),
  }
}

watch(
  () => [open.value, props.rule, props.prefill],
  () => {
    if (!open.value) return
    const r = props.rule ?? props.prefill
    form.value = r
      ? {
          ...blank(),
          ...r,
          id: props.rule ? r.id : '',
          gateway: r.gateway ?? '',
          priority: r.priority ?? '',
          limited: Boolean(r.limit),
          limitRate: r.limit?.rate ?? 20,
          limitUnit: r.limit?.unit ?? 'minute',
          limitBurst: r.limit?.burst ?? 0,
          limitPerSource: r.limit ? Boolean(r.limit.perSource) : true,
          source: endpointForm(r.source),
          destination: endpointForm(r.destination, r.destZone ?? ''),
        }
      : blank()
  },
  { immediate: true },
)

const portsAllowed = computed(() => ['tcp', 'udp', 'tcp+udp'].includes(form.value.protocol))

// A gateway decides where the traffic leaves, so it cannot be combined
// with a destination that is a zone, and only an accept rule sends
// anything anywhere.
const gatewayAllowed = computed(
  () => form.value.action === 'accept' && form.value.destination.mode !== 'zone',
)

watch(gatewayAllowed, (ok) => {
  if (!ok) form.value.gateway = ''
})

// A priority decides what a flow yields to, so there has to be a flow: a
// rule that drops the traffic has nothing to prioritise.
const priorityAllowed = computed(() => form.value.action === 'accept')

watch(priorityAllowed, (ok) => {
  if (!ok) form.value.priority = ''
})

// A limit rations what a rule lets through, so there has to be something
// let through: a rule that refuses the traffic has already refused it.
const limitAllowed = computed(() => form.value.action === 'accept')

watch(limitAllowed, (ok) => {
  if (!ok) form.value.limited = false
})

function endpointOut(f: EndpointForm, allowPorts: boolean) {
  const out: Endpoint = {}
  if (f.mode === 'addresses') out.addresses = parseList(f.addresses)
  if (f.mode === 'alias') out.alias = f.alias
  if (f.mode === 'peer') out.peer = f.peer
  if (f.mode === 'self') out.self = true
  if (allowPorts && f.portMode === 'ports') out.ports = parseList(f.ports)
  if (allowPorts && f.portMode === 'alias') out.portAlias = f.portAlias
  // An inversion only travels with something to invert; "not anything" is
  // rejected by the server rather than silently meaning "everything".
  if (f.notAddresses && f.mode !== 'any' && f.mode !== 'zone') out.notAddresses = true
  if (allowPorts && f.notPorts && f.portMode !== 'any') out.notPorts = true
  return out
}

function save() {
  const f = form.value
  const out: Rule = {
    id: f.id || newId('r'),
    description: f.description,
    enabled: f.enabled,
    zone: f.zone,
    action: f.action,
    protocol: f.protocol,
    source: endpointOut(f.source, portsAllowed.value),
    destination: endpointOut(f.destination, portsAllowed.value),
  }
  if (f.destination.mode === 'zone' && f.destination.zone) out.destZone = f.destination.zone
  if (f.log) out.log = true
  if (f.schedule) out.schedule = f.schedule
  if (f.gateway && gatewayAllowed.value) out.gateway = f.gateway
  if (f.priority && priorityAllowed.value) out.priority = f.priority
  if (f.limited && limitAllowed.value) {
    out.limit = { rate: Number(f.limitRate) || 1, unit: f.limitUnit }
    if (Number(f.limitBurst) > 0) out.limit.burst = Number(f.limitBurst)
    if (f.limitPerSource) out.limit.perSource = true
  }
  if (!out.description) delete out.description
  const after = props.rule || props.placeAfter === 'bottom' ? '' : props.placeAfter
  if (after) config.insertRuleAfter(out, after)
  else config.upsertRule(out)
  emit('saved', out)
  open.value = false
}
</script>

<template>
  <AppDialog
    v-model:open="open"
    :title="rule?.id ? `Rule ${rule.id}` : `Add rule in ${zoneName}`"
    :description="`Traffic entering ${zoneName}, whether for this router or forwarded through it.`"
  >
    <form id="rule-form" class="space-y-4" @submit.prevent="save">
      <FormField id="rule-desc" label="Description">
        <input id="rule-desc" v-model="form.description" class="input" />
      </FormField>
      <div class="grid gap-4 sm:grid-cols-2">
        <FormField id="rule-action" label="Action">
          <select id="rule-action" v-model="form.action" class="input">
            <option value="accept">Accept</option>
            <option value="drop">Drop</option>
            <option value="reject">Reject</option>
          </select>
        </FormField>
        <FormField id="rule-proto" label="Protocol">
          <select id="rule-proto" v-model="form.protocol" class="input">
            <option value="any">Any</option>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="tcp+udp">TCP + UDP</option>
            <option value="icmp">ICMP / ICMPv6</option>
          </select>
        </FormField>
        <FormField
          v-if="config.routeTargets.length"
          id="rule-gateway"
          label="Route through"
          :hint="
            gatewayAllowed
              ? 'Sends matching traffic out this gateway instead of the default route.'
              : 'Only an accept rule whose destination is not a zone can choose a gateway.'
          "
        >
          <select
            id="rule-gateway"
            v-model="form.gateway"
            class="input"
            :disabled="!gatewayAllowed"
          >
            <option value="">Default route</option>
            <option v-for="t in config.routeTargets" :key="t.name" :value="t.name">
              {{ t.name }}{{ t.kind === 'group' ? ' (group)' : ''
              }}{{ t.enabled ? '' : ' (disabled)' }}
            </option>
          </select>
        </FormField>
        <FormField
          v-if="config.shapedInterfaces.length"
          id="rule-priority"
          label="Priority"
          :hint="priorityAllowed ? PRIORITY_HINT : 'Only an accept rule can set a priority.'"
        >
          <select
            id="rule-priority"
            v-model="form.priority"
            class="input"
            :disabled="!priorityAllowed"
          >
            <option value="">{{ UNSET_LABEL }}</option>
            <option v-for="t in TIERS" :key="t.value" :value="t.value">
              {{ tierOption(t) }}
            </option>
          </select>
        </FormField>
        <FormField
          v-if="config.schedules.length"
          id="rule-schedule"
          label="Schedule"
          hint="Outside the window the rule does not match."
        >
          <select id="rule-schedule" v-model="form.schedule" class="input">
            <option value="">Always</option>
            <option v-for="s in config.schedules" :key="s.name" :value="s.name">
              {{ s.name }} ({{ s.start }}–{{ s.end }})
            </option>
          </select>
        </FormField>
      </div>

      <EndpointFields
        v-model="form.source"
        side="source"
        :zone="form.zone"
        :ports-allowed="portsAllowed"
      />
      <EndpointFields v-model="form.destination" side="destination" :ports-allowed="portsAllowed" />

      <fieldset class="field-group">
        <legend>Rate limit</legend>
        <ToggleRow
          v-model="form.limited"
          label="Hold this traffic to a rate"
          :hint="limitAllowed ? '' : 'Only an accept rule can hold traffic to a rate.'"
          :disabled="!limitAllowed"
        />
        <div v-if="limitAllowed && form.limited" class="flex flex-wrap items-start gap-4">
          <FormField id="rule-limit-rate" label="Allowed">
            <input
              id="rule-limit-rate"
              v-model="form.limitRate"
              class="input w-32 max-sm:w-full"
              type="number"
              min="1"
            />
          </FormField>
          <FormField id="rule-limit-unit" label="Period">
            <select id="rule-limit-unit" v-model="form.limitUnit" class="input w-48 max-sm:w-full">
              <option value="second">per second</option>
              <option value="minute">per minute</option>
              <option value="hour">per hour</option>
            </select>
          </FormField>
          <FormField
            id="rule-limit-burst"
            label="Burst"
            hint="Allowed at once before the rate applies."
          >
            <input
              id="rule-limit-burst"
              v-model="form.limitBurst"
              class="input w-32 max-sm:w-full"
              type="number"
              min="0"
            />
          </FormField>
          <FormField
            id="rule-limit-per-source"
            label="Counted"
            hint="Per source keeps one busy host from spending everybody's allowance."
          >
            <select
              id="rule-limit-per-source"
              v-model="form.limitPerSource"
              class="input w-48 max-sm:w-full"
            >
              <option :value="true">per source address</option>
              <option :value="false">everybody together</option>
            </select>
          </FormField>
        </div>
        <p v-if="form.limited && limitAllowed" class="text-sm text-ink-muted">
          {{
            form.limitPerSource
              ? 'Over the limit a packet from that source is dropped.'
              : 'Over the limit a packet falls through to the rules below, system rules included.'
          }}
        </p>
      </fieldset>

      <div class="flex flex-wrap gap-4 text-sm">
        <ToggleRow v-model="form.enabled" label="Enabled" />
        <ToggleRow
          v-model="form.log"
          label="Log matches"
          :hint="form.action === 'accept' ? '' : 'Logs at most 10 packets a second.'"
        />
      </div>
    </form>
    <template #footer>
      <button type="button" class="btn-secondary" @click="open = false">Cancel</button>
      <button type="submit" form="rule-form" class="btn-primary">Save to draft</button>
    </template>
  </AppDialog>
</template>
