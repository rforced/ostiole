<script setup lang="ts">
import { ArrowDown, ArrowUp, Plus } from '@lucide/vue'
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import AppNotice from '@/components/AppNotice.vue'
import ConfirmButton from '@/components/ConfirmButton.vue'
import SectionCard from '@/components/SectionCard.vue'
import { takesURLs } from '@/lib/aliases'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/async'
import { actionTone } from '@/lib/badge'
import { useDraftRows } from '@/lib/draft'
import { describeEndpoint } from '@/lib/endpoint'
import { formatCount } from '@/lib/format'
import { isURL } from '@/lib/lists'
import { useReorder } from '@/lib/reorder'
import { useTabHash } from '@/lib/tabs'
import { tierBadge, tierLabel } from '@/lib/tiers'
import { useAuthStore } from '@/stores/auth'
import { useCanExplain, type ExplainKind } from '@/stores/aiExplain'
import type { Counters, FeedsStatus, Rule, SystemRule } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'
import AskAiButton from '@/views/firewall/ai/AskAiButton.vue'
import ExplainDialog from '@/views/firewall/ai/ExplainDialog.vue'
import RuleDialog from '@/views/firewall/RuleDialog.vue'
import RulesReviewSection from '@/views/firewall/RulesReviewSection.vue'
import SystemRuleRow from '@/views/firewall/SystemRuleRow.vue'
import SystemRulesSummary from '@/views/firewall/SystemRulesSummary.vue'

/** Where each system rule is controlled from, by the setting the server names. */
const SETTINGS: Record<string, string> = {
  zone: '/interfaces#zones',
  interface: '/interfaces',
  dhcp: '/services/dhcp',
  discovery: '/services/discovery',
  shaping: '/traffic/shaping',
  dns: '/services/dns',
  enforcement: '/services/dns#enforcement',
  queryLog: '/services/dns#queries',
  upnp: '/services/upnp',
  ntp: '/services/time',
  proxy: '/services/proxy#service',
  wireguard: '/vpn/wireguard',
  tailscale: '/vpn/tailscale',
  wireless: '/wireless',
  nat: '/firewall/nat',
  protection: '/firewall/protection',
  routing: '/routing',
  certificates: '/system/certificates',
}

const pageOf = (s: SystemRule) =>
  s.chain === 'reply_prerouting' ? '/routing#routes' : SETTINGS[s.setting ?? '']

const auth = useAuthStore()
const config = useConfigStore()
const route = useRoute()
const router = useRouter()
const editing = ref<Rule | null>(null)
const open = ref(false)
const counters = ref<Counters>({})

/**
 * The zone lives in the URL hash, like the tabs of a page: a reload comes
 * back to the rules you were reading, and a link from somewhere that names a
 * rule can land on the zone holding it. A zone that is deleted while you are
 * on it takes you to the first one rather than to an empty table.
 */
const zone = useTabHash(() => config.zones.map((z) => z.name))

const rules = computed(() => config.rulesForZone(zone.value))
const { moveClass, reorder } = useReorder()

/**
 * The rules Ostiole adds on its own, around the zone's rules and in the
 * order the kernel meets them. They follow the draft, so a zone that just
 * got anti-lockout shows it at once. Like the counters they are decoration.
 */
const {
  rows: system,
  error: systemError,
  updatedAt: systemRead,
} = useDraftRows((draft) => api.systemRules(draft))

/**
 * The table waits for the first read of the system rules. They land above
 * and below the zone's own rules, and arriving after those they would push
 * them down the moment they appear. A read that fails shows the zone's
 * rules alone.
 */
const ready = computed(() => Boolean(systemRead.value || systemError.value))

function inZone(row: SystemRule) {
  return !row.zones?.length || row.zones.includes(zone.value)
}
const before = computed(() => system.value.filter((s) => !s.after && inZone(s)))
const after = computed(() => system.value.filter((s) => s.after && inZone(s)))

/**
 * Each group of system rules starts folded into its summary row. What is
 * open is kept per browser, the same for every zone.
 */
const OPEN_KEY = 'ostiole.rules.systemOpen'
type Group = 'before' | 'after'

function loadOpen(): Record<Group, boolean> {
  let raw: unknown = null
  try {
    raw = JSON.parse(localStorage.getItem(OPEN_KEY) ?? 'null')
  } catch {
    /* unreadable, so folded */
  }
  const r = (raw && typeof raw === 'object' ? raw : {}) as Partial<Record<Group, unknown>>
  return { before: r.before === true, after: r.after === true }
}

const groupsOpen = ref(loadOpen())
const shownBefore = computed(() => (groupsOpen.value.before ? before.value : []))
const shownAfter = computed(() => (groupsOpen.value.after ? after.value : []))

function toggleGroup(group: Group) {
  groupsOpen.value = { ...groupsOpen.value, [group]: !groupsOpen.value[group] }
  try {
    if (groupsOpen.value.before || groupsOpen.value.after) {
      localStorage.setItem(OPEN_KEY, JSON.stringify(groupsOpen.value))
    } else {
      localStorage.removeItem(OPEN_KEY)
    }
  } catch {
    /* storage full or blocked */
  }
}

/** A system rule may count under more than one kernel rule; they are summed. */
function sum(keys: string[] | undefined) {
  let total = 0
  let counted = false
  for (const key of keys ?? []) {
    const c = counters.value[key]
    if (!c) continue
    total += c.packets
    counted = true
  }
  return counted ? total : ''
}
const packets = (row: SystemRule) => sum(row.keys)
/** What a rule's sampled log kept, under the same keys its log rule counts by. */
const logged = (row: SystemRule) => sum(row.logKeys)
const total = (rows: SystemRule[]) => sum([...new Set(rows.flatMap((r) => r.keys ?? []))])

/**
 * What an operator rule's sampled log kept, when fewer than it counted: the
 * log sees at most ten a second of a rule that drops or rejects.
 */
function ruleLogged(r: Rule) {
  const kept = counters.value[`log:${r.id}`]?.packets
  const seen = counters.value[r.id]?.packets
  return kept !== undefined && seen !== undefined && kept < seen ? kept : ''
}

/**
 * Which interfaces the selected zone covers. Worth showing: a VLAN assigned
 * to an existing zone has no tab of its own here, and without this the only
 * clue is that the zone list is shorter than the interface list.
 */
const members = computed(() =>
  config.interfaces.filter((i) => i.zone === zone.value).map((i) => i.name),
)

// Counters are decoration; a failed read leaves the column blank.
useAsync(
  async () => {
    counters.value = await api.counters()
  },
  { interval: 5000, immediate: true },
)

/**
 * The fetched lists the firewall does not hold yet: never fetched for the
 * sources an alias names now, or found missing after a push. A rule that
 * names one matches nothing until it loads. A failed read shows no notes.
 */
const feeds = ref<FeedsStatus[]>([])
useAsync(
  async () => {
    feeds.value = await api.aliases.feeds()
  },
  { interval: 30000, immediate: true },
)
const notLoaded = computed(
  () => new Set(feeds.value.filter((f) => !f.known || f.notLoaded).map((f) => f.alias)),
)

/** Whether an alias has entries written beside its URLs, which its sets hold before a fetch. */
function hasWritten(name: string) {
  const a = config.aliases.find((x) => x.name === name)
  return Boolean(a && takesURLs(a.type) && (a.entries ?? []).some((e) => !isURL(e)))
}

/** Whether a gateway or group a rule names is on, so the rule marks its traffic. */
function gatewayOn(name: string) {
  return [...config.gateways, ...config.gatewayGroups].some((g) => g.name === name && g.enabled)
}

/**
 * What a rule does while a list it names is not in the firewall, or ''.
 * Inverting one holds the whole rule back, except the gateway's mark. A
 * list named plainly matches only what is written beside its URLs.
 */
function listNote(r: Rule) {
  if (!r.enabled) return ''
  const named = [
    {
      name: r.source.self ? '' : r.source.alias,
      inverted: Boolean(r.source.notAddresses),
      ports: false,
    },
    {
      name: r.destination.self ? '' : r.destination.alias,
      inverted: Boolean(r.destination.notAddresses),
      ports: false,
    },
    { name: r.source.portAlias, inverted: Boolean(r.source.notPorts), ports: true },
    { name: r.destination.portAlias, inverted: Boolean(r.destination.notPorts), ports: true },
  ].filter((n): n is { name: string; inverted: boolean; ports: boolean } =>
    Boolean(n.name && notLoaded.value.has(n.name)),
  )
  const names = [...new Set(named.map((n) => n.name))]
  if (names.length === 0) return ''
  const which = names.length === 1 ? `List ${names[0]} is` : `Lists ${names.join(', ')} are`
  const head = `${which} not in the firewall yet. Until ${names.length === 1 ? 'it loads' : 'they load'}, this rule`
  const empty = named.some((n) => !n.inverted && !hasWritten(n.name))
  if (named.some((n) => n.inverted)) {
    if (r.gateway && gatewayOn(r.gateway) && !empty) {
      return `${head} accepts nothing and sends the traffic it covers through ${r.gateway}.`
    }
    return `${head} matches nothing.`
  }
  if (empty) return `${head} matches nothing.`
  const what = named.every((n) => n.ports)
    ? 'ports'
    : named.some((n) => n.ports)
      ? 'entries'
      : 'addresses'
  return `${head} matches only the ${what} written beside the URL.`
}

function add() {
  editing.value = null
  open.value = true
}

function edit(rule: Rule) {
  editing.value = rule
  open.value = true
}

function toggle(rule: Rule) {
  config.upsertRule({ ...rule, enabled: !rule.enabled })
}

const canExplain = useCanExplain()
const explaining = ref<{ kind: ExplainKind; target: string } | null>(null)
const explainOpen = ref(false)

function explain(kind: ExplainKind, target = '') {
  explaining.value = { kind, target }
  explainOpen.value = true
}

/**
 * An alias page can send somebody here to write the rule that uses a
 * list: `?block=<alias>` opens a new drop rule with it filled in — as the
 * source for an address list, as the ports for a port list. The query is
 * dropped straight away, so a reload does not reopen the dialog on a rule
 * that may already have been saved.
 */
onMounted(() => {
  const name = route.query.block
  if (typeof name !== 'string' || !name) return
  const alias = config.aliases.find((a) => a.name === name)
  void router.replace({ path: route.path, hash: route.hash })
  if (!alias) return
  editing.value = {
    id: '',
    description: `Block ${name}`,
    enabled: true,
    zone: zone.value,
    action: 'drop',
    protocol: alias.type === 'ports' ? 'tcp+udp' : 'any',
    log: false,
    source: alias.type === 'ports' ? {} : { alias: name },
    destination: alias.type === 'ports' ? { portAlias: name } : {},
  }
  open.value = true
})
</script>

<template>
  <div class="space-y-5">
    <AppNotice v-if="!config.zones.length">
      No zones yet, so a rule has nowhere to go.
      <RouterLink to="/interfaces#zones" class="link">Add one</RouterLink>.
    </AppNotice>
    <AppNotice v-else-if="zone && !members.length">
      No interface is in zone <span class="font-mono">{{ zone }}</span
      >, so these rules match nothing.
      <RouterLink to="/interfaces" class="link">Assign one</RouterLink>.
    </AppNotice>

    <SectionCard title="Rules" :count="rules.length" flush>
      <template #intro>
        First match wins, top to bottom. Unmatched traffic is
        {{ config.zoneRefuses(zone) ? 'rejected' : 'dropped' }}.
        <template v-if="members.length">
          Zone <span class="font-mono">{{ zone }}</span> covers
          <span class="font-mono">{{ members.join(', ') }}</span
          >. To give one of them rules of its own,
          <RouterLink to="/interfaces" class="link">move it to its own zone</RouterLink>.
        </template>
      </template>
      <template #actions>
        <div class="flex gap-1 rounded-md border border-line p-0.5" role="group" aria-label="Zone">
          <button
            v-for="z in config.zones"
            :key="z.name"
            type="button"
            class="rounded px-2.5 py-1 font-mono text-sm max-sm:min-h-10 max-sm:px-4"
            :class="z.name === zone ? 'bg-surface-2 text-ink' : 'text-ink-muted hover:text-ink'"
            :aria-pressed="z.name === zone"
            @click="zone = z.name"
          >
            {{ z.name }}
          </button>
        </div>
        <AskAiButton />
        <button
          v-if="!auth.readOnly"
          type="button"
          class="btn-secondary"
          :disabled="!zone"
          @click="add"
        >
          <Plus class="size-4" aria-hidden="true" /> Add rule
        </button>
      </template>
      <!-- On a phone a rule is three lines: its description; its action and
           what it matches; its buttons. -->
      <table class="table table-flow">
        <thead>
          <tr>
            <th class="w-8"></th>
            <th>Action</th>
            <th>Protocol</th>
            <th>Source</th>
            <th>Destination</th>
            <th>Via</th>
            <th>Description</th>
            <th class="num">Packets</th>
            <th></th>
          </tr>
        </thead>
        <tbody v-if="!ready">
          <tr>
            <td colspan="9" class="text-ink-muted">Reading…</td>
          </tr>
        </tbody>
        <TransitionGroup v-else tag="tbody" :css="false" :move-class="moveClass">
          <SystemRulesSummary
            v-if="before.length"
            key="summary:before"
            place="before"
            :rules="before"
            :open="groupsOpen.before"
            :packets="total(before)"
            :can-explain="canExplain"
            @toggle="toggleGroup('before')"
            @explain="explain('system')"
          />
          <SystemRuleRow
            v-for="s in shownBefore"
            :key="`system:${s.chain}:${s.keys?.join() ?? ''}:${s.description}`"
            :rule="s"
            :packets="packets(s)"
            :logged="logged(s)"
            :to="pageOf(s)"
          />
          <tr v-if="rules.length === 0" key="empty">
            <td colspan="9" class="text-ink-muted">No rules of your own in this zone.</td>
          </tr>
          <tr
            v-for="(r, i) in rules"
            :key="r.id"
            class="max-sm:relative max-sm:pl-12"
            :class="{ 'opacity-50': !r.enabled, 'row-changed': config.isChanged('rules', r.id) }"
          >
            <td class="max-sm:absolute max-sm:top-0.5 max-sm:left-1">
              <label class="max-sm:flex max-sm:size-11 max-sm:items-center max-sm:justify-center">
                <input
                  type="checkbox"
                  class="checkbox"
                  :checked="r.enabled"
                  :disabled="auth.readOnly"
                  :aria-label="`Enable ${r.id}`"
                  @change="toggle(r)"
                />
              </label>
            </td>
            <td class="max-sm:order-2">
              <span class="inline-flex items-center gap-1.5">
                <span class="badge" :class="actionTone(r.action)">{{ r.action }}</span>
                <span v-if="r.log" class="badge">log</span>
                <span v-if="r.schedule" class="badge">{{ r.schedule }}</span>
              </span>
            </td>
            <td class="font-mono text-code max-sm:order-3">{{ r.protocol }}</td>
            <td class="font-mono text-code max-sm:order-3">
              {{ describeEndpoint(r.source, true) }}
            </td>
            <td
              class="font-mono text-code max-sm:order-3 max-sm:before:mr-2 max-sm:before:content-['→']"
            >
              {{ describeEndpoint(r.destination, true, r.destZone) }}
            </td>
            <td class="font-mono text-code max-sm:hidden">
              <span class="inline-flex items-center gap-1.5">
                <span v-if="r.gateway" class="badge" :title="`Routed through ${r.gateway}`"
                  >→ {{ r.gateway }}</span
                >
              </span>
              <span
                v-if="r.priority"
                :class="tierBadge(r.priority)"
                :title="`Priority ${tierLabel(r.priority)}`"
                >{{ tierLabel(r.priority) }}</span
              >
            </td>
            <td class="max-sm:order-1 max-sm:basis-full max-sm:font-medium">
              {{ r.description }}
              <p v-if="listNote(r)" class="text-sm font-normal text-warn">
                {{ listNote(r) }}
              </p>
            </td>
            <td class="num font-mono text-code max-sm:hidden">
              {{ counters[r.id] ? formatCount(counters[r.id]?.packets ?? 0) : '' }}
              <div v-if="ruleLogged(r) !== ''" class="font-sans text-xs text-ink-muted">
                {{ formatCount(Number(ruleLogged(r))) }} logged
              </div>
            </td>
            <td class="actions max-sm:order-4 max-sm:basis-full max-sm:text-left">
              <template v-if="!auth.readOnly">
                <button
                  type="button"
                  class="icon-btn"
                  :disabled="i === 0"
                  :aria-label="`Move ${r.id} up`"
                  @click="reorder(() => config.moveRule(r.id, -1))"
                >
                  <ArrowUp class="size-4" />
                </button>
                <button
                  type="button"
                  class="icon-btn"
                  :disabled="i === rules.length - 1"
                  :aria-label="`Move ${r.id} down`"
                  @click="reorder(() => config.moveRule(r.id, 1))"
                >
                  <ArrowDown class="size-4" />
                </button>
              </template>
              <button
                type="button"
                class="link-action"
                :aria-label="auth.readOnly ? `Checks for rule ${r.id}` : `Explain rule ${r.id}`"
                @click="explain('rule', r.id)"
              >
                {{ auth.readOnly ? 'Checks' : 'Explain' }}
              </button>
              <button type="button" class="link-action" @click="edit(r)">
                {{ auth.readOnly ? 'View' : 'Edit' }}
              </button>
              <ConfirmButton
                label="Delete"
                :question="`Delete rule ${r.id}?`"
                :description="r.description"
                @confirm="config.removeRule(r.id)"
              />
            </td>
          </tr>
          <SystemRulesSummary
            v-if="after.length"
            key="summary:after"
            place="after"
            :rules="after"
            :open="groupsOpen.after"
            :packets="total(after)"
            :can-explain="canExplain"
            @toggle="toggleGroup('after')"
            @explain="explain('system')"
          />
          <SystemRuleRow
            v-for="s in shownAfter"
            :key="`system:${s.chain}:${s.keys?.join() ?? ''}:${s.description}`"
            :rule="s"
            :packets="packets(s)"
            :logged="logged(s)"
            :to="pageOf(s)"
          />
        </TransitionGroup>
      </table>
    </SectionCard>

    <RulesReviewSection :reorder="reorder" />

    <RuleDialog v-model:open="open" :rule="editing" :zone="zone" />
    <ExplainDialog
      v-if="explaining"
      :key="`${explaining.kind}:${explaining.target}`"
      v-model:open="explainOpen"
      :kind="explaining.kind"
      :target="explaining.target"
    />
  </div>
</template>
