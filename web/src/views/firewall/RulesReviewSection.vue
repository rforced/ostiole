<script setup lang="ts">
import type { PropType } from 'vue'
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'

import ErrorLine from '@/components/ErrorLine.vue'
import SectionCard from '@/components/SectionCard.vue'
import {
  MOVE_LOCKOUT_WARN,
  RATE_LIMIT_NOTE,
  REVIEW_NOT_CHECKED,
  STALE_DRAFT_NOTE,
  findingKey,
  itemLabel,
  itemLink,
  moveRuleAbove,
  notJudgedSummary,
  useRulesReview,
} from '@/lib/review'
import type { OneToOneNAT, PortForward, ReviewAction, ReviewFinding, Rule } from '@/lib/types.gen'
import { useCanExplain } from '@/stores/aiExplain'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { useConfirmStore } from '@/stores/confirm'
import ExplainDialog from '@/views/firewall/ai/ExplainDialog.vue'
import OneToOneDialog from '@/views/firewall/OneToOneDialog.vue'
import PortForwardDialog from '@/views/firewall/PortForwardDialog.vue'
import RuleDialog from '@/views/firewall/RuleDialog.vue'

const props = defineProps({
  /** Optional reorder wrapper from RulesPage so moved rows slide in the table above. */
  reorder: {
    type: Function as PropType<(change: () => void) => void>,
    default: (change: () => void) => change(),
  },
})

const auth = useAuthStore()
const config = useConfigStore()
const confirm = useConfirmStore()
const router = useRouter()

const { report, state, error, retrying, draftGen, fetchedGen, actionsReady, recheck } =
  useRulesReview()

const findings = computed(() => report.value?.findings ?? [])
const notJudgedText = computed(() => notJudgedSummary(report.value?.notJudged))
const showActions = computed(() => !auth.readOnly && actionsReady.value)
const canExplain = useCanExplain()

/** Checked finding counts by level, shown outside the model box in ExplainDialog. */
const checkedSummary = computed(() => {
  let warnings = 0
  let notes = 0
  for (const f of findings.value) {
    if (f.level === 'warning') warnings++
    else notes++
  }
  const parts: string[] = []
  if (warnings > 0) parts.push(`${warnings} ${warnings === 1 ? 'warning' : 'warnings'}`)
  if (notes > 0) parts.push(`${notes} ${notes === 1 ? 'note' : 'notes'}`)
  return parts.length ? `${parts.join(', ')}.` : ''
})

/** Stays mounted once opened so closing keeps its transition. */
const explaining = ref(false)
const explainOpen = ref(false)
function openExplain() {
  explaining.value = true
  explainOpen.value = true
}

/** Rows where an action arrived for an older draft, keyed by the draftGen when it happened. */
const staleRows = ref<Record<string, number>>({})

const editingRule = ref<Rule | null>(null)
const ruleDialogOpen = ref(false)
const editingPf = ref<PortForward | null>(null)
const pfDialogOpen = ref(false)
const editingOne = ref<OneToOneNAT | null>(null)
const oneDialogOpen = ref(false)

function isFresh(gen: number) {
  return gen > 0 && gen === draftGen.value && gen === fetchedGen.value && state.value === 'ready'
}

function markStale(key: string) {
  staleRows.value = { ...staleRows.value, [key]: draftGen.value }
  recheck()
}

function isStaleRow(f: ReviewFinding) {
  return staleRows.value[findingKey(f)] === draftGen.value
}

function hasLockoutWarn(f: ReviewFinding) {
  return (f.actions ?? []).some((a) => a.action === 'move_above' && a.warn === 'may_lock_out')
}

async function runAction(f: ReviewFinding, a: ReviewAction) {
  const key = findingKey(f)
  const gen = fetchedGen.value
  if (!isFresh(gen)) {
    markStale(key)
    return
  }
  if (staleRows.value[key] !== undefined) {
    const next = { ...staleRows.value }
    delete next[key]
    staleRows.value = next
  }
  switch (a.action) {
    case 'remove': {
      const existing = config.rules.find((r) => r.id === a.id)
      const ok = await confirm.ask({
        question: `Delete rule ${a.id}?`,
        description: existing?.description ?? '',
        confirmLabel: 'Delete',
      })
      if (!ok) return
      if (!isFresh(gen)) {
        markStale(key)
        return
      }
      config.removeRule(a.id)
      return
    }
    case 'move_above': {
      if (!a.above) return
      props.reorder(() => moveRuleAbove(config, a.id, a.above ?? ''))
      return
    }
    case 'edit': {
      switch (a.kind) {
        case 'rule': {
          const r = config.rules.find((x) => x.id === a.id)
          if (!r) return
          editingRule.value = r
          ruleDialogOpen.value = true
          return
        }
        case 'portForward': {
          const pf = (config.nat.portForwards ?? []).find((x) => x.id === a.id)
          if (!pf) return
          editingPf.value = pf
          pfDialogOpen.value = true
          return
        }
        case 'oneToOne': {
          const o = (config.nat.oneToOne ?? []).find((x) => x.id === a.id)
          if (!o) return
          editingOne.value = o
          oneDialogOpen.value = true
          return
        }
        case 'upnp':
          if (router) void router.push('/services/upnp')
          return
      }
    }
  }
}
</script>

<template>
  <SectionCard title="Rule Review" :count="findings.length" flush data-rules-review>
    <template #actions>
      <button
        v-if="canExplain && findings.length > 0"
        type="button"
        class="btn-secondary"
        :disabled="!actionsReady"
        data-explain-review
        @click="openExplain"
      >
        Explain all
      </button>
    </template>
    <div v-if="state === 'failed'" class="p-4">
      <ErrorLine>{{ error }}</ErrorLine>
    </div>
    <template v-else>
      <div
        v-if="retrying"
        class="card-strip border-b border-line text-sm text-ink-muted"
        data-review-retrying
      >
        {{ RATE_LIMIT_NOTE }}
      </div>
      <div
        v-else-if="state === 'reading' && findings.length"
        class="card-strip border-b border-line text-sm text-ink-muted"
        aria-busy="true"
        data-review-checking
      >
        Checking again.
      </div>
      <table class="table table-flow">
        <thead>
          <tr>
            <th>Level</th>
            <th>Item</th>
            <th>Finding</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!findings.length">
            <td colspan="4" class="text-ink-muted">
              {{ state === 'reading' || state === 'idle' ? 'Reading…' : 'No findings.' }}
            </td>
          </tr>
          <tr
            v-for="f in findings"
            :key="findingKey(f)"
            data-review-finding
            :data-code="f.code"
            :data-reason="f.reason"
          >
            <td>
              <span class="badge" :class="{ 'badge-warn': f.level === 'warning' }">
                {{ f.level }}
              </span>
            </td>
            <td class="font-mono text-code">
              <template v-if="(f.items ?? []).length">
                <template v-for="(it, idx) in f.items ?? []" :key="`${it.kind}:${it.id}`">
                  <template v-if="idx > 0">, </template>
                  <RouterLink :to="itemLink(it)" class="link">{{ itemLabel(it) }}</RouterLink>
                </template>
              </template>
              <RouterLink v-else-if="f.reason === 'upnp'" to="/services/upnp" class="link">
                UPnP
              </RouterLink>
            </td>
            <td>
              <p>{{ f.text }}</p>
              <p
                v-if="showActions && hasLockoutWarn(f)"
                class="mt-1 text-sm text-warn"
                data-lockout-warn
              >
                {{ MOVE_LOCKOUT_WARN }}
              </p>
              <p v-if="isStaleRow(f)" class="mt-1 text-sm text-ink-muted" data-stale-note>
                {{ STALE_DRAFT_NOTE }}
              </p>
            </td>
            <td class="actions">
              <template v-if="showActions">
                <template
                  v-for="a in f.actions ?? []"
                  :key="`${a.action}:${a.kind}:${a.id}:${a.above ?? ''}`"
                >
                  <button
                    v-if="a.action === 'remove'"
                    type="button"
                    class="link-action enabled:hover:text-bad"
                    data-action="remove"
                    @click="void runAction(f, a)"
                  >
                    Remove
                  </button>
                  <button
                    v-else-if="a.action === 'edit'"
                    type="button"
                    class="link-action"
                    data-action="edit"
                    @click="void runAction(f, a)"
                  >
                    Edit
                  </button>
                  <button
                    v-else-if="a.action === 'move_above'"
                    type="button"
                    class="link-action"
                    data-action="move_above"
                    @click="void runAction(f, a)"
                  >
                    Move above {{ a.above }}
                  </button>
                </template>
              </template>
            </td>
          </tr>
        </tbody>
      </table>
    </template>

    <template #footer>
      <div class="space-y-1 text-sm">
        <p v-if="notJudgedText" data-not-judged>{{ notJudgedText }}</p>
        <p v-if="report?.pairBudgetExhausted" data-pair-budget>
          Too many rules to check every pair.
        </p>
        <p>
          Unused aliases and schedules are listed under
          <RouterLink to="/system/configuration#unused" class="link"
            >System › Configuration › Unused</RouterLink
          >.
        </p>
        <p data-review-not-checked>{{ REVIEW_NOT_CHECKED }}</p>
      </div>
    </template>
  </SectionCard>

  <RuleDialog v-model:open="ruleDialogOpen" :rule="editingRule" :zone="editingRule?.zone ?? ''" />
  <PortForwardDialog v-model:open="pfDialogOpen" :forward="editingPf" />
  <OneToOneDialog v-model:open="oneDialogOpen" :entry="editingOne" />
  <ExplainDialog v-if="explaining" v-model:open="explainOpen" kind="review">
    <template v-if="checkedSummary" #facts>
      <p class="text-sm" data-review-checked>{{ checkedSummary }}</p>
      <p v-if="notJudgedText" class="text-sm text-ink-muted">{{ notJudgedText }}</p>
    </template>
  </ExplainDialog>
</template>
