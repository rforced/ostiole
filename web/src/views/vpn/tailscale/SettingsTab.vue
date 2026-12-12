<script setup lang="ts">
import { computed } from 'vue'

import ConfirmButton from '@/components/ConfirmButton.vue'
import FormField from '@/components/FormField.vue'
import SectionCard from '@/components/SectionCard.vue'
import ToggleRow from '@/components/ToggleRow.vue'
import { TURN_OFF_NOTICE, VIA_TAILNET_NOTICE, useTailscaleStatus } from '@/lib/tailscaleStatus'
import { adminOnly, useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'

/** The one name a Tailscale interface may have; every tool assumes it. */
const DEVICE = 'tailscale0'
/** The port peers dial by default. */
const DEFAULT_PORT = 41641

const auth = useAuthStore()
const config = useConfigStore()
const { status } = useTailscaleStatus()
const node = computed(() => config.tailscale)
/** Deleting the node turns Tailscale off, which logs the router out once the apply is confirmed. */
const deleteNote = computed(() => {
  if (!status.value?.package.applied) return ''
  return status.value.viaTailnet ? `${TURN_OFF_NOTICE} ${VIA_TAILNET_NOTICE}` : TURN_OFF_NOTICE
})
const ts = computed(() => node.value?.tailscale ?? null)
const exitNodeGateway = computed(() =>
  config.gateways.find((g) => g.enabled && g.interface === DEVICE && g.exitNode),
)

const internalZones = computed(() => config.zones.filter((z) => !z.external))
/** The zones with networks to offer; one without an address has nothing to add. */
const routableZones = computed(() => internalZones.value.filter((z) => zonePrefixes(z.name).length))

function join() {
  config.upsertInterface({
    name: DEVICE,
    enabled: true,
    zone: internalZones.value[0]?.name ?? config.zones[0]?.name ?? '',
    ipv4: { mode: 'none' },
    ipv6: { mode: 'none' },
    tailscale: { port: DEFAULT_PORT },
  })
}

/** A field the model leaves out when it is empty. */
function optional(key: 'hostname' | 'loginServer') {
  return computed({
    get: () => ts.value?.[key] ?? '',
    set: (v: string) => {
      const t = ts.value
      if (!t) return
      if (v) t[key] = v
      else delete t[key]
    },
  })
}

const hostname = optional('hostname')
const loginServer = optional('loginServer')

/** A switch the model leaves out when it is off. */
function flag(key: 'advertiseExitNode' | 'acceptRoutes' | 'logUploads') {
  return computed({
    get: () => Boolean(ts.value?.[key]),
    set: (on: boolean) => {
      const t = ts.value
      if (!t) return
      if (on) t[key] = true
      else delete t[key]
    },
  })
}
const advertiseExitNode = flag('advertiseExitNode')
const acceptRoutes = flag('acceptRoutes')
const logUploads = flag('logUploads')

const port = computed({
  get: () => ts.value?.port ?? 0,
  set: (v: number | string) => {
    const t = ts.value
    if (!t) return
    const n = Number(v)
    if (n) t.port = n
    else delete t.port
  },
})

const routes = computed({
  get: () => (ts.value?.advertiseRoutes ?? []).join(', '),
  set: (v: string) => {
    const t = ts.value
    if (!t) return
    const list = v
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
    if (list.length) t.advertiseRoutes = list
    else delete t.advertiseRoutes
  },
})

/** The IPv4 networks a zone's interfaces hold, for the button per zone. */
function zonePrefixes(zone: string) {
  return config.interfaces
    .filter((i) => i.zone === zone && i.ipv4?.mode === 'static' && i.ipv4.address)
    .map((i) => maskPrefix(i.ipv4?.address ?? ''))
    .filter(Boolean)
}

/** 192.168.1.1/24 is written down as the network it is on. */
function maskPrefix(address: string) {
  const [addr = '', bits] = address.split('/')
  const width = Number(bits)
  const parts = addr.split('.').map(Number)
  if (parts.length !== 4 || !Number.isInteger(width) || width < 0 || width > 32) return ''
  const [a = 0, b = 0, c = 0, d = 0] = parts
  const value = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0
  const mask = width === 0 ? 0 : (0xffffffff << (32 - width)) >>> 0
  const net = value & mask
  return `${(net >>> 24) & 255}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}/${width}`
}

function addZone(zone: string) {
  const t = ts.value
  if (!t) return
  const list = new Set(t.advertiseRoutes ?? [])
  for (const p of zonePrefixes(zone)) list.add(p)
  t.advertiseRoutes = [...list]
}
</script>

<template>
  <div v-if="!node" class="space-y-5">
    <SectionCard title="Tailscale" intro="This router is not on a tailnet.">
      <template v-if="!auth.readOnly" #actions>
        <button
          type="button"
          class="btn-secondary"
          :disabled="!auth.isAdmin"
          :title="auth.isAdmin ? undefined : adminOnly('join', 'a tailnet')"
          @click="join"
        >
          Join a tailnet
        </button>
      </template>
    </SectionCard>
  </div>

  <div v-else class="space-y-5">
    <SectionCard title="Node" :locked="auth.readOnly">
      <template #actions>
        <ToggleRow
          v-model="node.enabled"
          variant="switch"
          label="Enabled"
          aria-label="Tailscale enabled"
          :disabled="!auth.isAdmin"
          :title="auth.isAdmin ? undefined : adminOnly('turn', 'Tailscale on or off')"
        />
      </template>

      <div class="space-y-5">
        <fieldset class="field-group">
          <legend>Network</legend>
          <div class="fields fields-card">
            <FormField
              id="ts-zone"
              label="Zone"
              hint="Nothing is forwarded until this zone has a rule."
            >
              <select id="ts-zone" v-model="node.zone" class="input font-mono">
                <option v-for="z in config.zones" :key="z.name" :value="z.name">
                  {{ z.name }}
                </option>
              </select>
            </FormField>
            <FormField
              id="ts-port"
              label="Port"
              hint="41641 is the default. 0 still listens on it, but the firewall opens nothing, so peers reach this node directly only by hole punching, otherwise through Tailscale's relays."
            >
              <input
                id="ts-port"
                v-model.number="port"
                type="number"
                min="0"
                max="65535"
                class="input"
              />
            </FormField>
          </div>
        </fieldset>

        <fieldset class="field-group">
          <legend>Routes</legend>
          <div class="max-w-2xl space-y-2">
            <FormField
              id="ts-routes"
              label="Advertise routes"
              hint="Comma separated. Needs a rule from the zone above."
            >
              <input id="ts-routes" v-model="routes" type="text" class="input font-mono" />
            </FormField>
            <div v-if="routableZones.length && !auth.readOnly" class="flex flex-wrap gap-2">
              <button
                v-for="z in routableZones"
                :key="z.name"
                type="button"
                class="btn-secondary"
                @click="addZone(z.name)"
              >
                Add {{ z.name }}'s networks
              </button>
            </div>
          </div>
          <ToggleRow
            v-model="advertiseExitNode"
            label="Advertise as exit node"
            :hint="
              exitNodeGateway
                ? `Cannot advertise an exit node while gateway ${exitNodeGateway.name} uses one.`
                : 'Tailnet devices reach the internet through this router. Needs a rule from its zone to an external zone.'
            "
          />
          <ToggleRow
            v-model="acceptRoutes"
            label="Accept routes"
            hint="Other nodes' networks become routes on this router."
          />
        </fieldset>

        <fieldset class="field-group">
          <legend>Identity</legend>
          <div class="fields fields-card">
            <FormField id="ts-hostname" label="Hostname" hint="The router's name.">
              <input id="ts-hostname" v-model="hostname" type="text" class="input font-mono" />
            </FormField>
            <FormField
              id="ts-login-server"
              label="Login server"
              hint="Tailscale's. Changing it needs a log out."
            >
              <input
                id="ts-login-server"
                v-model="loginServer"
                type="text"
                class="input font-mono"
              />
            </FormField>
          </div>
        </fieldset>

        <fieldset class="field-group">
          <legend>Privacy</legend>
          <ToggleRow
            v-model="logUploads"
            label="Log uploads"
            hint="Off keeps the daemon's logs on this router. Tailscale support cannot help
              without them."
          />
        </fieldset>
      </div>
    </SectionCard>

    <SectionCard>
      <div class="flex flex-wrap items-center justify-between gap-3">
        <p class="text-ink-muted">
          Interface <span class="font-mono">{{ node.name }}</span> in zone
          <span class="font-mono">{{ node.zone || 'unassigned' }}</span> ·
          <RouterLink to="/interfaces" class="link">Interfaces</RouterLink>
        </p>
        <ConfirmButton
          label="Delete"
          :question="`Delete ${node.name} from the configuration?`"
          :description="deleteNote"
          :dependents="config.interfaceDependents(node.name)"
          :typed="node.name"
          :disabled="!auth.isAdmin"
          :title="auth.isAdmin ? undefined : adminOnly('delete', 'the Tailscale interface')"
          @confirm="config.removeInterface(node.name)"
        />
      </div>
    </SectionCard>
  </div>
</template>
