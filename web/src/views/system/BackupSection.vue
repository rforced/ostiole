<script setup lang="ts">
import { Download, Upload } from '@lucide/vue'
import { computed, ref } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import FormField from '@/components/FormField.vue'
import SectionCard from '@/components/SectionCard.vue'
import ToggleRow from '@/components/ToggleRow.vue'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/async'
import type { RestoreResponse } from '@/lib/types.gen'
import { adminOnly, useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { useConfirmStore } from '@/stores/confirm'
import RestorePreview from '@/views/system/RestorePreview.vue'

const auth = useAuthStore()
const config = useConfigStore()
const confirm = useConfirmStore()
const note = ref('')
const withUsers = ref(false)
const downloadPassphrase = ref('')
const redact = ref(false)
const restorePassphrase = ref('')
const pending = ref<RestoreResponse | null>(null)
const chosen = ref<{ file: File; passphrase: string } | null>(null)
const fileInput = ref<HTMLInputElement | null>(null)

const download = useAsync(async () => {
  const { blob, name } = await api.config.backup({
    users: withUsers.value && !redact.value,
    note: note.value,
    passphrase: downloadPassphrase.value,
    redact: redact.value,
  })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
  downloadPassphrase.value = ''
})

const restore = useAsync(async (file: File) => {
  const passphrase = restorePassphrase.value
  pending.value = null
  chosen.value = null
  pending.value = await api.config.restore(file, passphrase)
  chosen.value = { file, passphrase }
  restorePassphrase.value = ''
})

const busy = computed(() => download.busy.value || restore.busy.value)

function forget() {
  pending.value = null
  chosen.value = null
  restorePassphrase.value = ''
}

async function chooseFile(event: Event) {
  const file = (event.target as HTMLInputElement).files?.[0]
  if (!file) return
  await restore.run(file)
  if (fileInput.value) fileInput.value.value = ''
}

async function loadIntoDraft() {
  if (
    config.dirty &&
    !(await confirm.ask({
      question: 'Replace the current draft?',
      description: 'Its unapplied changes are lost.',
      confirmLabel: 'Replace',
    }))
  )
    return
  if (!pending.value) return
  config.replaceDraft(pending.value.config)
  forget()
}
</script>

<template>
  <div class="space-y-5">
    <SectionCard v-if="!auth.readOnly" title="Download" :locked="!auth.isAdmin">
      <div class="space-y-4">
        <ErrorLine v-if="download.error.value">
          {{ download.error.value }}
        </ErrorLine>
        <div class="fields fields-card">
          <FormField id="bk-note" label="Description" hint="Stored in the file.">
            <input id="bk-note" v-model="note" class="input" placeholder="optional" />
          </FormField>
          <FormField
            id="bk-passphrase"
            label="Passphrase"
            hint="Empty writes plain JSON anyone can read, the AI assistant key included."
          >
            <input
              id="bk-passphrase"
              v-model="downloadPassphrase"
              type="password"
              class="input"
              autocomplete="new-password"
            />
          </FormField>
        </div>
        <ToggleRow
          id="bk-redact"
          v-model="redact"
          label="Leave secrets out"
          hint="For sharing. The draft asks for them on restore, and the AI assistant key is left out."
        />
        <ToggleRow
          id="bk-users"
          v-model="withUsers"
          :disabled="redact"
          label="Include administrator accounts"
          hint="Their password hashes go in the file."
        />
        <div class="flex max-w-2xl justify-end gap-2 pt-2">
          <ActionButton
            kind="primary"
            label="Download backup"
            busy-label="Downloading…"
            :icon="Download"
            :busy="download.busy.value"
            :disabled="busy"
            @click="download.run"
          />
        </div>
      </div>
      <template v-if="auth.isOperator" #footer>{{ adminOnly('download', 'a backup') }}</template>
    </SectionCard>

    <SectionCard v-if="!auth.readOnly" title="Restore">
      <div class="space-y-4">
        <ErrorLine v-if="restore.error.value">{{ restore.error.value }}</ErrorLine>
        <div class="fields fields-card">
          <FormField
            id="bk-restore-passphrase"
            label="Passphrase"
            hint="Only for an encrypted file."
          >
            <input
              id="bk-restore-passphrase"
              v-model="restorePassphrase"
              type="password"
              class="input"
              autocomplete="off"
            />
          </FormField>
        </div>
        <div class="flex max-w-2xl justify-end gap-2 pt-2">
          <ActionButton
            label="Restore from file"
            busy-label="Restoring…"
            :icon="Upload"
            :busy="restore.busy.value"
            :disabled="busy"
            @click="fileInput?.click()"
          />
        </div>
        <input
          ref="fileInput"
          type="file"
          accept="application/json,.json,.age"
          class="sr-only"
          aria-label="Backup file"
          @change="chooseFile"
        />

        <RestorePreview
          v-if="pending"
          :pending="pending"
          :ai-source="chosen"
          @load="loadIntoDraft"
          @cancel="forget"
          @release="chosen = null"
        />
      </div>
    </SectionCard>
  </div>
</template>
