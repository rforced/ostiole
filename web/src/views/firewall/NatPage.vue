<script setup lang="ts">
import { Plus } from '@lucide/vue'
import { computed, ref } from 'vue'

import ConfirmButton from '@/components/ConfirmButton.vue'
import FormField from '@/components/FormField.vue'
import SectionCard from '@/components/SectionCard.vue'
import { api } from '@/lib/api'
import { useDraftRows } from '@/lib/draft'
import type {
  OneToOneNAT,
  OutboundMode,
  OutboundRule,
  PortForward,
  SystemNAT,
} from '@/lib/types.gen'
import { tierBadge, tierLabel } from '@/lib/tiers'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import AskAiButton from '@/views/firewall/ai/AskAiButton.vue'
import OneToOneDialog from '@/views/firewall/OneToOneDialog.vue'
import OutboundDialog from '@/views/firewall/OutboundDialog.vue'
import PortForwardDialog from '@/views/firewall/PortForwardDialog.vue'

const auth = useAuthStore()
const config = useConfigStore()
const pfEditing = ref<PortForward | null>(null)
const pfOpen = ref(false)
const obEditing = ref<OutboundRule | null>(null)
const obOpen = ref(false)
const oneEditing = ref<OneToOneNAT | null>(null)
const oneOpen = ref(false)

const forwards = computed(() => config.nat.portForwards ?? [])
const oneToOne = computed(() => config.nat.oneToOne ?? [])
const outbound = computed(() => config.nat.outbound)

const MODE_HINTS: Record<string, string> = {
  automatic:
    "Masquerades IPv4 leaving every external zone, and IPv6 from a tunnel's private addresses. Nothing to configure.",
  hybrid: 'The rules below apply first, then the automatic masquerade.',
  manual: 'Only the rules below and 1:1 mappings. Anything else leaves untranslated.',
  disabled: 'Only 1:1 mappings are translated on the way out.',
}
const mode = computed({
  get: () => outbound.value.mode,
  set: (v: OutboundMode) => config.setOutboundMode(v),
})

/** Manual rules the mode leaves out: kept in the draft, not shown in the table. */
const unusedRules = computed(() =>
  mode.value === 'manual' || mode.value === 'hybrid' ? 0 : (outbound.value.rules ?? []).length,
)

/**
 * What this router writes on its own, read for the draft: the masquerade
 * automatic and hybrid mode put on each external zone, and a WireGuard
 * peer's Translate, which holds in every mode. The mode is checked here
 * too, because a draft that does not validate keeps the rows of the last
 * one that did, which may have been in another mode.
 */
const { rows: automatic } = useDraftRows((draft) => api.systemNat(draft))
const isPeerRow = (s: SystemNAT) =>
  (s.keys ?? []).some((k) => k.startsWith('nat_postrouting/peer-nat:'))
const shownAutomatic = computed(() =>
  mode.value === 'automatic' || mode.value === 'hybrid'
    ? automatic.value
    : automatic.value.filter(isPeerRow),
)

function addPf() {
  pfEditing.value = null
  pfOpen.value = true
}
function editPf(pf: PortForward) {
  pfEditing.value = pf
  pfOpen.value = true
}
function addOne() {
  oneEditing.value = null
  oneOpen.value = true
}
function editOne(o: OneToOneNAT) {
  oneEditing.value = o
  oneOpen.value = true
}
function addOb() {
  obEditing.value = null
  obOpen.value = true
}
function editOb(r: OutboundRule) {
  obEditing.value = r
  obOpen.value = true
}
</script>

<template>
  <div class="space-y-5">
    <SectionCard title="Port Forwards" :count="forwards.length" flush>
      <template v-if="!auth.readOnly" #actions>
        <AskAiButton />
        <button type="button" class="btn-secondary" @click="addPf">
          <Plus class="size-4" aria-hidden="true" /> Add port forward
        </button>
      </template>
      <!-- On a phone a row is three lines, as on Rules: its description;
           what it matches and where it goes; its buttons. -->
      <table class="table table-flow">
        <thead>
          <tr>
            <th>Zone</th>
            <th>Protocol</th>
            <th>Ports</th>
            <th>Destination</th>
            <th>Description</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="forwards.length === 0">
            <td colspan="6" class="text-ink-muted">No port forwards.</td>
          </tr>
          <tr
            v-for="pf in forwards"
            :key="pf.id"
            :class="{
              'opacity-50': !pf.enabled,
              'row-changed': config.isChanged('nat.portForwards', pf.id),
            }"
          >
            <td class="font-mono max-sm:order-2">{{ pf.zone }}</td>
            <td class="font-mono text-code max-sm:order-2">{{ pf.protocol }}</td>
            <td class="font-mono text-code max-sm:order-2">{{ (pf.ports ?? []).join(', ') }}</td>
            <td
              class="font-mono text-code max-sm:order-2 max-sm:before:mr-2 max-sm:before:content-['→']"
            >
              {{ pf.target }}<span v-if="pf.targetPort">:{{ pf.targetPort }}</span>
            </td>
            <td class="max-sm:order-1 max-sm:basis-full max-sm:font-medium">
              <span class="inline-flex items-center gap-1.5">
                {{ pf.description }}
                <span v-if="pf.reflection" class="badge">reflection</span>
                <span
                  v-if="pf.priority"
                  :class="tierBadge(pf.priority)"
                  :title="`Priority ${tierLabel(pf.priority)}`"
                  >{{ tierLabel(pf.priority) }}</span
                >
              </span>
            </td>
            <td class="actions max-sm:order-4 max-sm:basis-full max-sm:text-left">
              <button type="button" class="link-action" @click="editPf(pf)">
                {{ auth.readOnly ? 'View' : 'Edit' }}
              </button>
              <ConfirmButton
                label="Delete"
                :question="`Delete port forward ${pf.id}?`"
                :description="pf.description"
                @confirm="config.removePortForward(pf.id)"
              />
            </td>
          </tr>
        </tbody>
      </table>
    </SectionCard>

    <SectionCard title="1:1 NAT" :count="oneToOne.length" flush>
      <template v-if="!auth.readOnly" #actions>
        <button type="button" class="btn-secondary" @click="addOne">
          <Plus class="size-4" aria-hidden="true" /> Add 1:1 NAT
        </button>
      </template>
      <table class="table table-flow">
        <thead>
          <tr>
            <th>Zone</th>
            <th>External</th>
            <th>Internal</th>
            <th>Description</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="oneToOne.length === 0">
            <td colspan="5" class="text-ink-muted">No 1:1 mappings.</td>
          </tr>
          <tr
            v-for="o in oneToOne"
            :key="o.id"
            :class="{
              'opacity-50': !o.enabled,
              'row-changed': config.isChanged('nat.oneToOne', o.id),
            }"
          >
            <td class="font-mono max-sm:order-2">{{ o.zone }}</td>
            <td class="font-mono text-code max-sm:order-2">{{ o.external }}</td>
            <td
              class="font-mono text-code max-sm:order-2 max-sm:before:mr-2 max-sm:before:content-['→']"
            >
              {{ o.internal }}
            </td>
            <td class="max-sm:order-1 max-sm:basis-full max-sm:font-medium">{{ o.description }}</td>
            <td class="actions max-sm:order-4 max-sm:basis-full max-sm:text-left">
              <button type="button" class="link-action" @click="editOne(o)">
                {{ auth.readOnly ? 'View' : 'Edit' }}
              </button>
              <ConfirmButton
                label="Delete"
                :question="`Delete 1:1 NAT ${o.id}?`"
                :description="o.description"
                @confirm="config.removeOneToOne(o.id)"
              />
            </td>
          </tr>
        </tbody>
      </table>
    </SectionCard>

    <SectionCard title="Outbound NAT" :count="(outbound.rules ?? []).length" flush>
      <template v-if="(mode === 'manual' || mode === 'hybrid') && !auth.readOnly" #actions>
        <button type="button" class="btn-secondary" @click="addOb">
          <Plus class="size-4" aria-hidden="true" /> Add outbound rule
        </button>
      </template>
      <div class="card-strip">
        <FormField id="ob-mode" label="Mode" :hint="MODE_HINTS[mode]" class="max-w-lg">
          <select id="ob-mode" v-model="mode" class="input" :disabled="auth.readOnly">
            <option value="automatic">Automatic</option>
            <option value="hybrid">Hybrid</option>
            <option value="manual">Manual</option>
            <option value="disabled">Disabled</option>
          </select>
        </FormField>
        <p v-if="unusedRules" class="mt-3 text-ink-muted">
          {{ unusedRules }} {{ unusedRules === 1 ? 'rule is' : 'rules are' }} kept but not used in
          this mode.
        </p>
      </div>
      <template v-if="mode === 'manual' || mode === 'hybrid'">
        <table class="table table-flow">
          <thead>
            <tr>
              <th>Zone</th>
              <th>Sources</th>
              <th>Destination</th>
              <th>Leaves as</th>
              <th>Description</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="(outbound.rules ?? []).length === 0">
              <td colspan="6" class="text-ink-muted">
                {{
                  mode === 'hybrid'
                    ? 'No rules, so this behaves like automatic.'
                    : 'No rules, so nothing is translated.'
                }}
              </td>
            </tr>
            <tr
              v-for="r in outbound.rules ?? []"
              :key="r.id"
              :class="{
                'opacity-50': !r.enabled,
                'row-changed': config.isChanged('nat.outbound.rules', r.id),
              }"
            >
              <td class="font-mono max-sm:order-2">{{ r.zone }}</td>
              <td class="font-mono text-code max-sm:order-2">
                {{ r.source?.join(', ') || 'anything' }}
              </td>
              <td
                class="font-mono text-code max-sm:order-2 max-sm:before:mr-2 max-sm:before:content-['→']"
              >
                {{ r.destination?.join(', ') || 'anywhere' }}
              </td>
              <td
                class="font-mono text-code max-sm:order-2 max-sm:before:mr-1 max-sm:before:content-['as']"
              >
                <span v-if="r.noNat" class="badge">not translated</span>
                <template v-else-if="r.address">{{ r.address }}</template>
                <span v-else class="text-ink-muted">the interface address</span>
              </td>
              <td class="max-sm:order-1 max-sm:basis-full max-sm:font-medium">
                {{ r.description }}
              </td>
              <td class="actions max-sm:order-4 max-sm:basis-full max-sm:text-left">
                <button type="button" class="link-action" @click="editOb(r)">
                  {{ auth.readOnly ? 'View' : 'Edit' }}
                </button>
                <ConfirmButton
                  label="Delete"
                  :question="`Delete outbound rule ${r.id}?`"
                  :description="r.description"
                  @confirm="config.removeOutboundRule(r.id)"
                />
              </td>
            </tr>
          </tbody>
        </table>
      </template>
    </SectionCard>

    <SectionCard v-if="shownAutomatic.length" title="Automatic Rules" flush>
      <table class="table table-flow">
        <thead>
          <tr>
            <th>Zone</th>
            <th>Sources</th>
            <th>Destination</th>
            <th>Leaves as</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="s in shownAutomatic" :key="s.keys?.[0] ?? s.zone">
            <td class="font-mono max-sm:order-2">
              {{ s.zone }}
              <span class="ml-1 text-ink-muted">{{ (s.interfaces ?? []).join(', ') }}</span>
            </td>
            <td class="font-mono text-code max-sm:order-2">{{ s.source }}</td>
            <td
              class="font-mono text-code max-sm:order-2 max-sm:before:mr-2 max-sm:before:content-['→']"
            >
              {{ s.destination }}
            </td>
            <td
              class="font-mono text-code max-sm:order-2 max-sm:before:mr-1 max-sm:before:content-['as']"
            >
              <template v-if="s.to">{{ s.to }}</template>
              <span v-else class="text-ink-muted">the interface address</span>
            </td>
            <td class="actions max-sm:order-4 max-sm:basis-full max-sm:text-left">
              <span class="badge">locked</span>
            </td>
          </tr>
        </tbody>
      </table>
    </SectionCard>

    <PortForwardDialog v-model:open="pfOpen" :forward="pfEditing" />
    <OneToOneDialog v-model:open="oneOpen" :entry="oneEditing" />
    <OutboundDialog v-model:open="obOpen" :rule="obEditing" />
  </div>
</template>
