<script setup lang="ts">
import { ref } from 'vue'

import ErrorLine from '@/components/ErrorLine.vue'
import SectionCard from '@/components/SectionCard.vue'
import { ApiError, api } from '@/lib/api'
import { useAsync } from '@/lib/async'
import { useCanExplain } from '@/stores/aiExplain'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import ExplainDialog from '@/views/firewall/ai/ExplainDialog.vue'

const auth = useAuthStore()
const config = useConfigStore()
const text = ref('')
const which = ref('')
/** Which of the three is being fetched, so only that button reads as busy. */
const rendering = ref('')

async function confirmedRuleset() {
  try {
    return await api.ruleset()
  } catch (e) {
    throw e instanceof ApiError && e.status === 404 ? new Error('Nothing confirmed yet.') : e
  }
}

async function draftRuleset() {
  if (!config.draft) throw new Error('No draft to render.')
  return (await api.config.check(config.draft)).ruleset
}

/**
 * The network units the draft would install: the answer to "why is my
 * bridge not coming up" lives in these files, not in the ruleset.
 */
async function networkUnits() {
  if (!config.draft) throw new Error('No draft to render.')
  const files = (await api.config.check(config.draft)).network ?? {}
  const names = Object.keys(files).sort()
  if (!names.length) throw new Error('This build is managing no network units.')
  return names.map((n) => `==> ${n} <==\n${files[n]}`).join('\n')
}

const SOURCES: Record<string, () => Promise<string>> = {
  'confirmed ruleset': confirmedRuleset,
  'draft ruleset': draftRuleset,
  'draft network units': networkUnits,
}

const canExplain = useCanExplain()
/** Stays mounted once opened, so closing it keeps its animation. */
const explaining = ref(false)
const explainOpen = ref(false)
function explain() {
  explaining.value = true
  explainOpen.value = true
}

const render = useAsync(async (what: string) => {
  rendering.value = what
  try {
    const source = SOURCES[what]
    if (!source) throw new Error(`No source for ${what}.`)
    text.value = await source()
    which.value = what
  } finally {
    rendering.value = ''
  }
})
</script>

<template>
  <SectionCard title="Rendered Configuration">
    <template #actions>
      <button
        type="button"
        class="btn-secondary"
        :disabled="render.busy.value"
        :aria-busy="rendering === 'confirmed ruleset'"
        @click="render.run('confirmed ruleset')"
      >
        Show confirmed ruleset
      </button>
      <!-- Rendering checks the draft, which is an operator's. -->
      <template v-if="!auth.readOnly">
        <button
          type="button"
          class="btn-secondary"
          :disabled="!config.draft || render.busy.value"
          :aria-busy="rendering === 'draft ruleset'"
          @click="render.run('draft ruleset')"
        >
          Render the draft
        </button>
        <button
          type="button"
          class="btn-secondary"
          :disabled="!config.draft || render.busy.value"
          :aria-busy="rendering === 'draft network units'"
          @click="render.run('draft network units')"
        >
          Render network units
        </button>
      </template>
      <button
        v-if="canExplain"
        type="button"
        class="btn-secondary"
        :disabled="!config.draft"
        @click="explain"
      >
        Explain the system rules
      </button>
    </template>
    <div class="space-y-3">
      <p v-if="canExplain" class="text-sm text-ink-muted">
        Explain the system rules goes by the draft, which may differ from the ruleset shown here.
      </p>
      <ErrorLine v-if="render.error.value">{{ render.error.value }}</ErrorLine>
      <!-- The one black block in the product: a terminal is what this is. -->
      <pre
        v-if="text"
        class="max-h-96 overflow-auto rounded-md bg-neutral-950 p-3 font-mono text-code text-neutral-100"
        :aria-label="which"
        >{{ text }}</pre>
    </div>
  </SectionCard>
  <ExplainDialog v-if="explaining" v-model:open="explainOpen" kind="system" />
</template>
