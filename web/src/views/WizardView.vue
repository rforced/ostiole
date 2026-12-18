<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'

import ActionButton from '@/components/ActionButton.vue'
import ApplyPending from '@/components/ApplyPending.vue'
import AppNotice from '@/components/AppNotice.vue'
import FormField from '@/components/FormField.vue'
import HandoverNotice from '@/components/HandoverNotice.vue'
import PageHeader from '@/components/PageHeader.vue'
import SectionCard from '@/components/SectionCard.vue'
import ToggleRow from '@/components/ToggleRow.vue'
import { ApiError, api } from '@/lib/api'
import type { ApiIssue } from '@/lib/api'
import { applyWithConfirm } from '@/lib/apply'
import type { ApplyOutcome } from '@/lib/apply'
import { errorMessage } from '@/lib/async'
import { interfaceShape, linkShape, seedCandidates } from '@/lib/seedLinks'
import type { Config, HostReport, Interface, LiveLink, TailscaleStatus } from '@/lib/types.gen'
import { VIA_TAILNET_NOTICE } from '@/lib/tailscaleStatus'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { useSystemStore } from '@/stores/system'

const CONFIRM_SECONDS = 90

const router = useRouter()
const config = useConfigStore()
const system = useSystemStore()
const auth = useAuthStore()

const links = ref<LiveLink[]>([])
const host = ref<HostReport | null>(null)
const mode = ref<'router' | 'single'>('router')
const hostname = ref('')
const lan = ref('')
const lanAddress = ref('192.168.1.1/24')
const wan = ref('')
const managementFromWan = ref(false)
const services = ref(true)
const iface = ref('')
const dnsServers = ref('')
const managementSources = ref('')
const preview = ref<Config | null>(null)
/** Tailscale as the router has it, read once with the preview; null when it would not say. */
const tailscale = ref<TailscaleStatus | null>(null)
const applied = ref<ApplyOutcome | null>(null)
const error = ref('')
const issues = ref<ApiIssue[]>([])
/** The request in flight: 'preview', 'apply' or ''. */
const busy = ref('')
/** Set once the apply is confirmed, while the status is re-read. */
const finishing = ref(false)

const candidates = computed(() => seedCandidates(links.value))
const single = computed(() => mode.value === 'single')
const canPreview = computed(() =>
  single.value
    ? iface.value !== ''
    : lan.value !== '' && lanAddress.value.trim() !== '' && lan.value !== wan.value,
)
/** An SSH tunnel or the bundled proxy reaches the UI from the router itself, which the router says, so no source can match it. */
const sourcesHint = computed(() => {
  const address = auth.user?.address ?? ''
  if (address === '' || auth.user?.addressLocal)
    return 'Empty means any address. The router cannot see your address on this connection, so it cannot check that a list keeps you in.'
  return `Empty means any address. Yours is ${address}, and a list needs one that does not change.`
})

onMounted(async () => {
  // The notice is a courtesy: a host that will not say who has the addresses shows none.
  const hostRead = api.host.status().then(
    (report) => (host.value = report),
    () => undefined,
  )
  try {
    links.value = await api.interfaces.live()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
  // Sensible defaults: the interface holding the default route looks like WAN.
  const withAddr = candidates.value.filter((l) => (l.addresses?.length ?? 0) > 0)
  if (withAddr.length >= 2) {
    wan.value = withAddr[0]?.name ?? wan.value
    lan.value = withAddr[1]?.name ?? lan.value
  } else if (candidates.value.length >= 1) {
    lan.value = candidates.value[0]?.name ?? lan.value
  }
  iface.value = withAddr[0]?.name ?? candidates.value[0]?.name ?? ''
  // One link can only be a server's only interface.
  if (candidates.value.length === 1) mode.value = 'single'
  await hostRead
})

watch(mode, () => {
  preview.value = null
  error.value = ''
  issues.value = []
})

// The preview is the router's answer to what was typed; Apply sends it as it is.
watch(
  [
    hostname,
    lan,
    lanAddress,
    wan,
    managementFromWan,
    services,
    iface,
    dnsServers,
    managementSources,
  ],
  () => {
    preview.value = null
  },
)

function describe(l: LiveLink) {
  const shape = linkShape(l, links.value)
  const addrs = l.addresses?.length ? l.addresses.join(', ') : 'no address'
  return `${l.name} (${shape ? shape + ', ' : ''}${l.carrier ? 'up' : 'down'}${l.mac ? ', ' + l.mac : ''}, ${addrs})`
}

/** The preview's interfaces built on one with no zone: the VLANs on it, the bridge or bond it is a port of. */
function above(i: Interface) {
  return (preview.value?.interfaces ?? [])
    .filter(
      (o) =>
        o.vlan?.parent === i.name ||
        o.bridge?.members?.includes(i.name) ||
        o.bond?.members?.includes(i.name),
    )
    .map((o) => o.name)
}

const words = (text: string) => text.split(/[\s,]+/).filter(Boolean)

/** What the router is asked to start from, by mode. */
function starterRequest() {
  const base = { hostname: hostname.value.trim() }
  if (!single.value) {
    return {
      ...base,
      lan: lan.value,
      lanAddress: lanAddress.value.trim(),
      wan: wan.value,
      managementFromWan: wan.value !== '' && managementFromWan.value,
      services: services.value,
    }
  }
  // Only what was typed is sent, so the router's choice by address family stands.
  const dns = words(dnsServers.value)
  const sources = words(managementSources.value)
  return {
    ...base,
    lan: '',
    lanAddress: '',
    wan: iface.value,
    managementFromWan: true,
    services: false,
    ...(dns.length ? { dnsServers: dns } : {}),
    ...(sources.length ? { managementSources: sources } : {}),
  }
}

async function buildPreview() {
  error.value = ''
  issues.value = []
  busy.value = 'preview'
  try {
    preview.value = await api.config.starter(starterRequest())
    // A node from an earlier setup is turned off by this apply; a read that fails shows nothing.
    tailscale.value = await api.tailscale.status().catch(() => null)
  } catch (e) {
    preview.value = null
    if (e instanceof ApiError) {
      error.value = e.message
      issues.value = e.issues
    } else error.value = String(e)
  } finally {
    busy.value = ''
  }
}

async function apply() {
  if (!preview.value) return
  error.value = ''
  issues.value = []
  busy.value = 'apply'
  try {
    applied.value = await applyWithConfirm(preview.value, config.base || 'none', CONFIRM_SECONDS)
    await system.refresh()
  } catch (e) {
    if (e instanceof ApiError) {
      error.value = e.message
      issues.value = e.issues
    } else error.value = errorMessage(e)
  } finally {
    busy.value = ''
  }
}

/** The apply is confirmed and in force; the dashboard takes it from here. */
async function finish() {
  finishing.value = true
  // The configuration the wizard applied never went through the draft.
  await Promise.all([system.refresh(), config.resync()])
  finishing.value = false
  void router.replace('/')
}

function reverted() {
  applied.value = null
}

/** Each family's mode with what the interface keeps in it: an address, or the host part of SLAAC's. */
function addressing(i: Interface) {
  const v4 = i.ipv4.address ? ` ${i.ipv4.address}` : ''
  const v6 = i.ipv6.address
    ? ` ${i.ipv6.address}`
    : i.ipv6.token
      ? ` with host part ${i.ipv6.token}`
      : ''
  return `IPv4 ${i.ipv4.mode}${v4}, IPv6 ${i.ipv6.mode}${v6}`
}

/** The zones management stays open from, as the preview has them. */
const guarded = computed(() => (preview.value?.zones ?? []).filter((z) => config.antiLockoutOn(z)))
const openFromWan = computed(() => guarded.value.some((z) => z.external))
const openOn = computed(() =>
  (preview.value?.interfaces ?? [])
    .filter((i) => guarded.value.some((z) => z.name === i.zone))
    .map((i) => i.name),
)
const openFrom = computed(() => {
  if (guarded.value.some((z) => !z.antiLockout?.sources?.length)) return 'any address'
  const sources = [...new Set(guarded.value.flatMap((z) => z.antiLockout?.sources ?? []))]
  const v6 = sources.filter((s) => s.includes(':')).length
  // As the Rules page words a list that holds one family only.
  const closed = v6 === 0 ? ' (IPv6 closed)' : v6 === sources.length ? ' (IPv4 closed)' : ''
  return sources.join(', ') + closed
})
</script>

<template>
  <div class="mx-auto max-w-2xl space-y-5">
    <PageHeader
      title="Set Up This Router"
      intro="Choose how this machine is connected, then check what will be applied."
    />

    <p v-if="finishing" role="status" class="text-sm text-ink-muted">Confirmed.</p>
    <template v-else-if="applied">
      <ApplyPending :deadline="applied.deadline ?? ''" @confirmed="finish" @reverted="reverted" />
    </template>

    <form v-else-if="!finishing" class="space-y-5" @submit.prevent="buildPreview">
      <HandoverNotice :report="host" />

      <fieldset class="field-group">
        <legend>Mode</legend>
        <ToggleRow
          id="mode-router"
          v-model="mode"
          variant="radio"
          name="mode"
          value="router"
          label="Router"
          hint="A LAN and a WAN on separate interfaces."
          :disabled="candidates.length === 1"
        />
        <ToggleRow
          id="mode-single"
          v-model="mode"
          variant="radio"
          name="mode"
          value="single"
          label="Single interface"
          hint="A server with one interface, which keeps its addresses."
        />
      </fieldset>

      <FormField id="hostname" label="Hostname" hint="Optional.">
        <input
          id="hostname"
          v-model="hostname"
          class="input"
          autocomplete="off"
          spellcheck="false"
        />
      </FormField>

      <template v-if="!single">
        <FormField
          id="lan"
          label="LAN interface"
          hint="Anti-lockout keeps the UI and SSH reachable from here."
        >
          <select id="lan" v-model="lan" class="input" required>
            <option value="" disabled>Choose</option>
            <option v-for="l in candidates" :key="l.name" :value="l.name">{{ describe(l) }}</option>
          </select>
        </FormField>

        <FormField
          id="lan-address"
          label="LAN address"
          hint="Address and prefix length, like 192.168.1.1/24."
        >
          <input
            id="lan-address"
            v-model="lanAddress"
            class="input font-mono"
            required
            spellcheck="false"
          />
        </FormField>

        <FormField
          id="wan"
          label="WAN interface"
          hint="Optional. Keeps a static address it routes through now, with its gateway. Otherwise it takes its addresses by DHCP and SLAAC. NATs outbound traffic."
        >
          <select id="wan" v-model="wan" class="input">
            <option value="">None for now</option>
            <option
              v-for="l in candidates"
              :key="l.name"
              :value="l.name"
              :disabled="l.name === lan"
            >
              {{ describe(l) }}
            </option>
          </select>
        </FormField>

        <ToggleRow
          v-if="wan"
          v-model="managementFromWan"
          label="Allow management from the WAN side too"
          hint="Turns anti-lockout on for the wan zone, for a router administered over its public
            address. Untick it on the zone under Interfaces › Zones to take it away."
        />

        <ToggleRow
          v-model="services"
          label="Run DHCP and DNS for the LAN"
          hint="Hands out addresses and resolves names for LAN clients. Lookups go to Quad9, unencrypted."
        />
      </template>

      <template v-else>
        <FormField id="single-interface" label="Interface">
          <select id="single-interface" v-model="iface" class="input" required>
            <option value="" disabled>Choose</option>
            <option v-for="l in candidates" :key="l.name" :value="l.name">
              {{ describe(l) }}
            </option>
          </select>
        </FormField>

        <FormField
          id="dns-servers"
          label="DNS servers"
          hint="Empty means Quad9. The router's own lookups go there, unencrypted."
        >
          <input
            id="dns-servers"
            v-model="dnsServers"
            class="input font-mono"
            placeholder="Quad9"
            autocapitalize="none"
            spellcheck="false"
          />
        </FormField>

        <FormField id="management-sources" label="Management sources" :hint="sourcesHint">
          <input
            id="management-sources"
            v-model="managementSources"
            class="input font-mono"
            placeholder="Any address"
            autocapitalize="none"
            spellcheck="false"
          />
        </FormField>

        <AppNotice kind="info">The web UI and SSH stay open on this interface.</AppNotice>
      </template>

      <div v-if="error" role="alert" class="text-sm text-bad">
        <p>{{ error }}</p>
        <ul v-if="issues.length" class="mt-1 list-disc pl-5">
          <li v-for="i in issues" :key="i.path">
            <span class="font-mono">{{ i.path }}</span
            >: {{ i.message }}
          </li>
        </ul>
      </div>

      <div class="flex items-center gap-3 max-sm:flex-wrap">
        <ActionButton
          type="submit"
          label="Preview"
          busy-label="Previewing…"
          :busy="busy === 'preview'"
          :disabled="busy !== '' || !canPreview"
        />
        <ActionButton
          v-if="preview"
          kind="primary"
          class="max-sm:flex-1"
          :label="`Apply with ${CONFIRM_SECONDS}s confirmation`"
          busy-label="Applying…"
          :busy="busy === 'apply'"
          :disabled="busy !== ''"
          @click="apply"
        />
        <RouterLink
          to="/"
          class="ml-auto text-sm text-ink-muted underline max-sm:inline-flex max-sm:min-h-11 max-sm:items-center"
          >Skip for now</RouterLink
        >
      </div>
    </form>

    <SectionCard v-if="preview && !applied" title="What Will Be Applied">
      <ul class="list-disc space-y-1 pl-5">
        <li v-for="z in preview.zones" :key="z.name">
          Zone <span class="font-mono">{{ z.name }}</span
          >: {{ z.description }}<span v-if="z.external">, external (outbound NAT)</span
          ><span v-if="config.antiLockoutOn(z)">, anti-lockout on</span>
        </li>
        <li v-for="i in preview.interfaces" :key="i.name">
          <span class="font-mono">{{ i.name }}</span
          ><template v-if="interfaceShape(i)"> ({{ interfaceShape(i) }})</template
          ><template v-if="i.zone">
            in <span class="font-mono">{{ i.zone }}</span
            >: {{ addressing(i) }}</template
          ><template v-else>: under {{ above(i).join(', ') || 'no other interface' }}</template>
        </li>
        <li v-for="r in preview.rules" :key="r.id">
          Rule <span class="font-mono">{{ r.id }}</span
          >: {{ r.description }}
        </li>
        <li v-for="g in preview.gateways ?? []" :key="g.name">
          Gateway <span class="font-mono">{{ g.name }}</span
          ><span v-if="g.address"> ({{ g.address }})</span>: measured at its next hop
        </li>
        <li v-if="single && preview.system.dnsServers?.length">
          DNS servers: <span class="font-mono">{{ preview.system.dnsServers.join(', ') }}</span>
        </li>
        <li v-if="single">
          Everything else inbound is dropped. Management ports
          {{ preview.system.management.webPort }} and {{ preview.system.management.sshPort }} stay
          open on <span class="font-mono">{{ openOn.join(', ') }}</span
          >, from {{ openFrom }}.
        </li>
        <li v-else>
          Everything else inbound is dropped. Management ports
          {{ preview.system.management.webPort }} and {{ preview.system.management.sshPort }} stay
          open from the LAN{{ openFromWan ? ' and the WAN' : '' }}.
        </li>
      </ul>
      <AppNotice v-if="single && preview.system.management.sshPasswords" class="mt-3">
        SSH accepts passwords here. Turn that off under System › General once a key works.
      </AppNotice>
      <AppNotice v-if="tailscale?.package.applied" class="mt-3">
        <p>
          Tailscale is running on this router from an earlier setup. Applying this logs it out and
          deletes its node key once the apply is confirmed, then removes Tailscale.
        </p>
        <p v-if="tailscale.viaTailnet">{{ VIA_TAILNET_NOTICE }}</p>
      </AppNotice>
    </SectionCard>
  </div>
</template>
