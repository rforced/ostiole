<script setup lang="ts">
import { Send } from '@lucide/vue'
import { computed, onMounted, ref, watch } from 'vue'

import ActionButton from '@/components/ActionButton.vue'
import AppNotice from '@/components/AppNotice.vue'
import ErrorLine from '@/components/ErrorLine.vue'
import FormField from '@/components/FormField.vue'
import RefreshButton from '@/components/RefreshButton.vue'
import SectionCard from '@/components/SectionCard.vue'
import ToggleRow from '@/components/ToggleRow.vue'
import { api } from '@/lib/api'
import { emptyText, useAsync } from '@/lib/async'
import { formatWhen } from '@/lib/format'
import { parseList } from '@/lib/lists'
import { formatDay, type ReportTimeCheck } from '@/lib/report'
import { ADMIN_ONLY, useAuthStore } from '@/stores/auth'
import type {
  Notifications,
  NotifyEmail,
  NotifyEvent,
  NotifyReport,
  NotifyStatus,
  NotifyWebhook,
  ServerTestResult,
} from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'

const REFRESH_MS = 15_000

const auth = useAuthStore()
const config = useConfigStore()
const settings = computed<Notifications>(() => config.notifications)
const email = computed<NotifyEmail>(() => settings.value.email ?? {})
const webhook = computed<NotifyWebhook>(() => settings.value.webhook ?? {})
const report = computed<NotifyReport>(() => settings.value.report ?? {})
// Where the router's news goes is an admin's to say, as the apply enforces.
const locked = computed(() => !auth.isAdmin)

const set = (
  patch: Partial<Notifications & NotifyEmail & NotifyWebhook>,
  part?: 'email' | 'webhook',
) => config.setNotifications(patch, part)

/** Sets a field of the daily report; an emptied one and an emptied block leave the draft. */
function setReport(patch: Partial<NotifyReport>) {
  const next: Record<string, unknown> = { ...report.value, ...patch }
  for (const [k, v] of Object.entries(next)) {
    if (v === '' || v === false || v == null) delete next[k]
  }
  config.setNotifications({ report: Object.keys(next).length ? next : null })
}

const REPORT_TIME = /^([01]\d|2[0-3]):[0-5]\d$/
const REPORT_DEFAULT_TIME = '07:00'
/** What the field shows, which a typo keeps until it is mended. */
const timeText = ref(report.value.time ?? '')
watch(
  () => report.value.time,
  (t) => {
    timeText.value = t ?? ''
  },
)
const timeBad = computed(
  () => timeText.value.trim() !== '' && !REPORT_TIME.test(timeText.value.trim()),
)

// A time that is not HH:MM goes into the draft as typed, so it shows as unsaved and the router refuses it at Apply.
function setTime() {
  setReport({ time: timeText.value.trim() })
}

const reportNeeds = computed(() =>
  settings.value.enabled && (email.value.enabled || webhook.value.enabled)
    ? ''
    : 'Needs Notifications on, with Mail or Webhook switched on.',
)

/** The days the router's clock skips or repeats the chosen time, which only matter while it sends. */
const timeCheck = ref<ReportTimeCheck>({})
let checking = 0
async function checkTime(time: string) {
  const mine = ++checking
  let found: ReportTimeCheck = {}
  try {
    found = await api.reports.timeCheck(time)
  } catch {
    /* no note is better than a wrong one */
  }
  if (mine === checking) timeCheck.value = found
}
watch(
  [() => report.value.enabled === true, () => report.value.time || REPORT_DEFAULT_TIME],
  ([on, time]) => {
    if (on && REPORT_TIME.test(time)) {
      void checkTime(time)
      return
    }
    checking++
    timeCheck.value = {}
  },
  { immediate: true },
)

/**
 * What a notice can be about, grouped the way the sidebar is. The values
 * are the dashboard's warning kinds and the ones only a notice has
 * (internal/notify).
 */
const KINDS = [
  {
    group: 'Firewall',
    kinds: [
      { value: 'fallback-ruleset', label: 'The fallback ruleset is loaded' },
      { value: 'table-missing', label: 'No ruleset is loaded' },
      { value: 'apply-reverted', label: 'An apply was not confirmed in time' },
      { value: 'apply-undone', label: 'An apply was undone at start' },
      { value: 'foreign-tables', label: 'Other rulesets are loaded' },
      {
        value: 'alias-not-loaded',
        label: 'A fetched list does not reach the firewall',
      },
    ],
  },
  {
    group: 'Network',
    kinds: [
      { value: 'gateway-down', label: 'A gateway stops answering' },
      { value: 'gateway-slow', label: 'A gateway is slow' },
      { value: 'gateway-lossy', label: 'A gateway is losing packets' },
      { value: 'interface-missing', label: 'An interface goes missing' },
      { value: 'forwarding-off', label: 'IP forwarding is off' },
    ],
  },
  {
    group: 'Services',
    kinds: [
      { value: 'service-down', label: 'A service stops running' },
      { value: 'conflicting-services', label: 'A conflicting service runs' },
      { value: 'tc-missing', label: 'Traffic shaping cannot run' },
      { value: 'feed-stale', label: 'A list stops refreshing' },
      {
        value: 'waf',
        label: 'What the web application firewall blocked, daily',
      },
    ],
  },
  {
    group: 'System',
    kinds: [
      { value: 'drive-failing', label: 'A drive reports it is failing' },
      { value: 'certificate', label: 'A certificate is not renewing' },
      {
        value: 'certificate-names',
        label: 'The built-in certificate misses a name',
      },
      {
        value: 'challenges-limited',
        label: 'Certificate checks may not reach the proxy',
      },
      { value: 'logs', label: 'The logs could take more than half the memory' },
      { value: 'remote-backup-failed', label: 'A remote backup fails' },
      {
        value: 'remote-backup-expiry',
        label: 'Remote backup copies can expire between runs',
      },
      { value: 'kernel-unsupported', label: 'The kernel is too old' },
      { value: 'kernel-settings', label: 'Kernel settings cannot be written' },
      { value: 'update-available', label: 'A new Ostiole release' },
      { value: 'os-updates', label: 'Package updates need attention' },
    ],
  },
]

const muted = (kind: string) => (settings.value.mute ?? []).includes(kind)

function setKind(kind: string, on: boolean) {
  const mute = new Set(settings.value.mute ?? [])
  if (on) mute.delete(kind)
  else mute.add(kind)
  set({ mute: [...mute].sort() })
}

const recipients = computed({
  get: () => (email.value.to ?? []).join(', '),
  set: (v) => set({ to: parseList(v) }, 'email'),
})

const status = ref<NotifyStatus>({ targets: {}, recent: [], waiting: 0 })
const recent = computed(() => status.value.recent ?? [])
const load = useAsync(
  async () => {
    status.value = await api.notifications.status()
  },
  { interval: REFRESH_MS },
)
onMounted(load.run)

const TARGETS: Record<string, string> = { email: 'Mail', webhook: 'Webhook' }
/** What each target did with the last test, in the order the form has them. */
const results = ref<ServerTestResult[]>([])
// The draft, not what is applied: the point is to find out before.
const testing = useAsync(async () => {
  results.value = []
  results.value = await api.notifications.test(config.draft?.notifications ?? {})
  await load.run()
})
const canTest = computed(() => auth.isAdmin && (email.value.enabled || webhook.value.enabled))

const headline = (e: NotifyEvent) => (e.level === 'ok' ? `Resolved: ${e.title}` : e.title)
const targetStates = computed(() =>
  Object.entries(TARGETS)
    .map(([key, label]) => ({
      key,
      label,
      ...(status.value.targets?.[key] ?? {}),
    }))
    .filter((t) => t.lastTried),
)
</script>

<template>
  <div class="space-y-5">
    <SectionCard
      title="Notifications"
      intro="What the dashboard warns about, by mail or to a webhook. Off, nothing leaves this router."
    >
      <template #actions>
        <ToggleRow
          id="nt-enabled"
          :model-value="settings.enabled === true"
          variant="switch"
          label="Enabled"
          aria-label="Notifications enabled"
          :disabled="locked"
          @update:model-value="set({ enabled: $event as boolean })"
        />
      </template>

      <div class="space-y-4">
        <fieldset class="field-group" :disabled="locked">
          <legend>Mail</legend>
          <ToggleRow
            id="nt-email"
            :model-value="email.enabled === true"
            label="Send mail"
            @update:model-value="set({ enabled: $event as boolean }, 'email')"
          />
          <div class="fields fields-card">
            <FormField
              id="nt-server"
              label="Mail server"
              hint="The port follows the security unless you give one."
            >
              <input
                id="nt-server"
                class="input font-mono"
                spellcheck="false"
                :value="email.server ?? ''"
                @change="
                  set(
                    {
                      server: ($event.target as HTMLInputElement).value.trim(),
                    },
                    'email',
                  )
                "
              />
            </FormField>
            <FormField id="nt-security" label="Security">
              <select
                id="nt-security"
                class="input"
                :value="email.security || 'starttls'"
                @change="
                  set(
                    {
                      security:
                        ($event.target as HTMLSelectElement).value === 'starttls'
                          ? ''
                          : ($event.target as HTMLSelectElement).value,
                    },
                    'email',
                  )
                "
              >
                <option value="starttls">STARTTLS, port 587</option>
                <option value="tls">TLS, port 465</option>
                <option value="none">None, port 25</option>
              </select>
            </FormField>
            <FormField id="nt-user" label="User name" hint="Empty sends without logging in.">
              <input
                id="nt-user"
                class="input"
                autocomplete="off"
                :value="email.username ?? ''"
                @change="
                  set(
                    {
                      username: ($event.target as HTMLInputElement).value.trim(),
                    },
                    'email',
                  )
                "
              />
            </FormField>
            <FormField id="nt-password" label="Password">
              <input
                id="nt-password"
                type="password"
                class="input"
                autocomplete="new-password"
                :value="email.password ?? ''"
                @change="set({ password: ($event.target as HTMLInputElement).value }, 'email')"
              />
            </FormField>
            <FormField
              id="nt-from"
              label="From"
              hint="An address, or a name and an address: Router <router@example.net>."
            >
              <input
                id="nt-from"
                class="input"
                :value="email.from ?? ''"
                @change="set({ from: ($event.target as HTMLInputElement).value.trim() }, 'email')"
              />
            </FormField>
            <FormField id="nt-to" label="To" hint="Comma separated.">
              <input id="nt-to" v-model.lazy="recipients" class="input" />
            </FormField>
          </div>
        </fieldset>

        <fieldset class="field-group" :disabled="locked">
          <legend>Webhook</legend>
          <ToggleRow
            id="nt-webhook"
            :model-value="webhook.enabled === true"
            label="Post to a webhook"
            @update:model-value="set({ enabled: $event as boolean }, 'webhook')"
          />
          <div class="fields fields-card">
            <FormField id="nt-url" label="URL" hint="https only.">
              <input
                id="nt-url"
                class="input font-mono"
                spellcheck="false"
                autocomplete="off"
                :value="webhook.url ?? ''"
                @change="set({ url: ($event.target as HTMLInputElement).value.trim() }, 'webhook')"
              />
            </FormField>
            <FormField id="nt-format" label="Format">
              <select
                id="nt-format"
                class="input"
                :value="webhook.format || 'json'"
                @change="
                  set(
                    {
                      format:
                        ($event.target as HTMLSelectElement).value === 'json'
                          ? ''
                          : ($event.target as HTMLSelectElement).value,
                    },
                    'webhook',
                  )
                "
              >
                <option value="json">JSON</option>
                <option value="slack">Slack, Mattermost or Google Chat</option>
                <option value="discord">Discord</option>
                <option value="ntfy">ntfy</option>
              </select>
            </FormField>
            <FormField id="nt-token" label="Token" hint="Sent as a bearer token. Empty sends none.">
              <input
                id="nt-token"
                type="password"
                class="input"
                autocomplete="new-password"
                :value="webhook.token ?? ''"
                @change="
                  set({ token: ($event.target as HTMLInputElement).value.trim() }, 'webhook')
                "
              />
            </FormField>
          </div>
        </fieldset>

        <fieldset class="field-group" :disabled="locked">
          <legend>Daily report</legend>
          <ToggleRow
            id="nt-report"
            :model-value="report.enabled === true"
            label="Send a daily report"
            :hint="reportNeeds"
            @update:model-value="setReport({ enabled: $event as boolean })"
          />
          <div class="fields fields-card">
            <FormField id="nt-report-time" label="Time">
              <input
                id="nt-report-time"
                v-model="timeText"
                class="input w-32 font-mono max-sm:w-full"
                inputmode="numeric"
                autocomplete="off"
                spellcheck="false"
                :placeholder="REPORT_DEFAULT_TIME"
                :aria-invalid="timeBad || undefined"
                @change="setTime"
              />
              <p class="text-sm text-ink-muted">HH:MM on the router's clock, 07:00 when empty.</p>
              <ErrorLine v-if="timeBad">Write the time as HH:MM, from 00:00 to 23:59.</ErrorLine>
              <AppNotice v-if="timeCheck.skipped" kind="warn" role="status">
                On {{ formatDay(timeCheck.skipped) }} the clocks skip this time. No report is sent
                that day.
              </AppNotice>
              <AppNotice v-if="timeCheck.repeated" kind="info" role="status">
                On {{ formatDay(timeCheck.repeated) }} this time comes twice. One report is sent.
              </AppNotice>
            </FormField>
          </div>
          <p class="max-w-3xl text-sm text-ink-muted">
            While it is on, the report replaces the daily count of what the web application firewall
            blocked. It carries counts, the names of gateways, sites, certificates and drives, and
            the address of this web UI. It never carries client addresses or device names, except in
            the AI summary when that is on, which is carried as written.
          </p>
        </fieldset>
      </div>
      <template v-if="auth.isOperator" #footer>{{ ADMIN_ONLY }}</template>
    </SectionCard>

    <SectionCard title="What to Send">
      <fieldset class="fields fields-card min-w-0" :disabled="locked">
        <div v-for="g in KINDS" :key="g.group" class="space-y-1.5">
          <p class="group-title">{{ g.group }}</p>
          <ToggleRow
            v-for="k in g.kinds"
            :key="k.value"
            :label="k.label"
            :model-value="!muted(k.value)"
            @update:model-value="setKind(k.value, $event as boolean)"
          />
        </div>
      </fieldset>
      <p class="mt-4 text-ink-muted">
        A warning goes out once it has held for a minute, and again when it ends.
      </p>
      <template v-if="auth.isOperator" #footer>{{ ADMIN_ONLY }}</template>
    </SectionCard>

    <SectionCard title="Sent" :count="recent.length" flush>
      <template #actions>
        <RefreshButton
          :busy="load.busy.value"
          :updated-at="load.updatedAt.value"
          @click="load.run"
        />
        <ActionButton
          v-if="!auth.readOnly"
          label="Send a test"
          busy-label="Sending…"
          :icon="Send"
          :busy="testing.busy.value"
          :disabled="!canTest"
          @click="testing.run"
        />
      </template>
      <div v-if="testing.error.value || results.length" class="card-strip space-y-1">
        <ErrorLine v-if="testing.error.value">{{ testing.error.value }}</ErrorLine>
        <p v-for="r in results" :key="r.target" :class="r.error ? 'text-bad' : 'text-ok'">
          {{ TARGETS[r.target] }}:
          {{ r.error || 'sent. Check that it arrived.' }}
        </p>
      </div>
      <div v-if="targetStates.length" class="card-strip">
        <dl class="kv">
          <template v-for="t in targetStates" :key="t.key">
            <dt>{{ t.label }}</dt>
            <dd>
              last sent {{ formatWhen(t.lastSent, 'never') }}
              <span v-if="t.lastError" class="block text-bad">{{ t.lastError }}</span>
            </dd>
          </template>
        </dl>
      </div>
      <table class="table table-stack">
        <thead>
          <tr>
            <th>Time</th>
            <th>Notices</th>
            <th>Went to</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!recent.length">
            <td colspan="3" class="text-ink-muted">
              {{ emptyText(load, 'No notifications.') }}
            </td>
          </tr>
          <tr v-for="r in recent" :key="r.time">
            <td class="when" data-label="Time">{{ formatWhen(r.time) }}</td>
            <td data-label="Notices">
              <div v-for="(e, i) in r.events ?? []" :key="i">
                {{ headline(e) }}
              </div>
              <div v-if="r.dropped" class="text-ink-muted">and {{ r.dropped }} dropped</div>
            </td>
            <td data-label="Went to">
              {{ (r.sent ?? []).map((s) => TARGETS[s] ?? s).join(', ') || '—' }}
              <div v-for="(err, target) in r.failed ?? {}" :key="target" class="text-bad">
                {{ TARGETS[target] ?? target }}: {{ err }}
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </SectionCard>
  </div>
</template>
