<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import ActionButton from '@/components/ActionButton.vue'
import AppNotice from '@/components/AppNotice.vue'
import AuthCard from '@/components/AuthCard.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import FormField from '@/components/FormField.vue'
import { ApiError } from '@/lib/api'
import { useAuthStore } from '@/stores/auth'

const MIN_PASSWORD = 12
const CODE_LENGTH = 12
/** The same rule as the input's pattern, so the button waits for it too. */
const USERNAME = /^[a-z][a-z0-9_.-]{0,31}$/

const auth = useAuthStore()
const router = useRouter()
const route = useRoute()

const code = ref('')
const username = ref('admin')
const password = ref('')
const confirm = ref('')
const error = ref('')
const busy = ref(false)

const badName = computed(() => username.value !== '' && !USERNAME.test(username.value.trim()))
const mismatch = computed(() => confirm.value !== '' && confirm.value !== password.value)
const tooShort = computed(() => password.value !== '' && password.value.length < MIN_PASSWORD)
const noCodeOnFile = computed(() => auth.setupCodeOnFile === false)
/** The server accepts the code with or without hyphens and spaces. */
const codeLength = computed(() => code.value.replace(/[-\s]/g, '').length)
const valid = computed(
  () =>
    codeLength.value === CODE_LENGTH &&
    USERNAME.test(username.value.trim()) &&
    password.value.length >= MIN_PASSWORD &&
    confirm.value === password.value,
)

/**
 * The link the router prints carries the code after a `#`, which a browser
 * never sends to a server. It is taken from the address, at first load or
 * when pasted into a tab that shows the page, so it does not stay in the
 * address bar or in history.
 */
function takeCode() {
  const params = new URLSearchParams(route.hash.slice(1))
  if (!params.has('code')) return
  void router.replace({ hash: '' })
  const given = (params.get('code') ?? '').trim()
  if (given === '') return
  code.value = given
  if (noCodeOnFile.value) void auth.refreshSetupCode()
}
watch(() => route.hash, takeCode, { immediate: true })

async function submit() {
  if (!valid.value) return
  error.value = ''
  busy.value = true
  try {
    await auth.setup(username.value.trim(), password.value, code.value.trim())
    await router.replace('/')
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : String(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <AuthCard title="Create the Admin Account" subtitle="This router has no accounts yet.">
    <form class="space-y-4" @submit.prevent="submit">
      <AppNotice v-if="noCodeOnFile" kind="info">
        Run <code class="font-mono text-code">ostiole setup-code</code> on the router to get a code.
      </AppNotice>
      <FormField
        id="setup-code"
        label="Setup code"
        :hint="noCodeOnFile ? '' : 'Printed at the end of the install, twelve characters.'"
      >
        <input
          id="setup-code"
          v-model="code"
          name="setup-code"
          autocomplete="off"
          autocapitalize="characters"
          spellcheck="false"
          required
          class="input font-mono"
        />
      </FormField>
      <FormField
        id="username"
        label="Username"
        hint="Lowercase letters, digits, '_', '.', or '-'. Starts with a letter."
      >
        <input
          id="username"
          v-model="username"
          name="username"
          autocomplete="username"
          autocapitalize="none"
          spellcheck="false"
          pattern="[a-z][a-z0-9_.\-]{0,31}"
          required
          class="input"
          :aria-invalid="badName"
        />
      </FormField>
      <FormField id="password" label="Password" :hint="`At least ${MIN_PASSWORD} characters.`">
        <input
          id="password"
          v-model="password"
          type="password"
          name="new-password"
          autocomplete="new-password"
          :minlength="MIN_PASSWORD"
          required
          class="input"
          :aria-invalid="tooShort"
        />
      </FormField>
      <FormField id="confirm" label="Repeat password">
        <input
          id="confirm"
          v-model="confirm"
          type="password"
          name="confirm-password"
          autocomplete="new-password"
          required
          class="input"
          :aria-invalid="mismatch"
        />
        <p v-if="mismatch" class="text-sm text-bad">Passwords do not match.</p>
      </FormField>
      <ErrorLine v-if="error" class="text-sm">{{ error }}</ErrorLine>
      <ActionButton
        type="submit"
        kind="primary"
        class="w-full"
        label="Create account and sign in"
        busy-label="Creating…"
        :busy="busy"
        :disabled="!valid"
      />
    </form>
  </AuthCard>
</template>
