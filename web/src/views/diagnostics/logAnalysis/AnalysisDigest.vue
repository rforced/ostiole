<script setup lang="ts">
import type { PropType } from 'vue'
import { computed } from 'vue'

import SectionCard from '@/components/SectionCard.vue'
import { formatBytes, formatCount, formatWhen } from '@/lib/format'
import { SOURCE_LABEL, levelMeta, windowLabel } from '@/lib/logAnalysis'
import type { Analysis } from '@/lib/types.gen'

const props = defineProps({
  analysis: { type: Object as PropType<Analysis>, required: true },
})

const includedSources = computed(() => (props.analysis.sources ?? []).filter((s) => s.included))
const findings = computed(() => props.analysis.findings ?? [])
const sharedActors = computed(() => props.analysis.correlations?.sharedActors ?? [])
const burstBuckets = computed(() => props.analysis.correlations?.burstBuckets ?? [])
const fw = computed(() => props.analysis.firewall ?? null)
const waf = computed(() => props.analysis.waf ?? null)
const req = computed(() => props.analysis.requests ?? null)

const rangeText = computed(() => {
  const a = props.analysis
  const by = a.by ? `, run by ${a.by}` : ''
  return `${windowLabel(a.window)}: ${formatWhen(a.from)} to ${formatWhen(a.to)} (built ${formatWhen(a.at)}${by}).`
})

function msText(ms: number) {
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms} ms`
}

function actorLabel(ip: string, device?: string) {
  return device ? `${ip} (${device})` : ip
}

function isShortCoverage(coveredFrom?: string) {
  if (!coveredFrom) return false
  return new Date(coveredFrom).getTime() - new Date(props.analysis.from).getTime() > 60_000
}
</script>

<template>
  <div class="space-y-5" data-checked>
    <SectionCard title="Checked by Ostiole" :intro="rangeText">
      <template #actions>
        <span class="badge" :class="levelMeta(analysis.level).tone">
          {{ levelMeta(analysis.level).word }}
        </span>
      </template>

      <div class="space-y-4">
        <div class="flex flex-wrap gap-2">
          <div
            v-for="s in includedSources"
            :key="s.source"
            class="rounded-md border border-line bg-surface-2 px-3 py-1.5 text-sm"
          >
            <span class="font-medium">{{ SOURCE_LABEL[s.source] ?? s.source }}:</span>
            {{ formatCount(s.scanned) }} scanned
            <span v-if="s.baselineScanned" class="text-ink-muted">
              (+{{ formatCount(s.baselineScanned) }} baseline)
            </span>
            <span v-if="isShortCoverage(s.coveredFrom)" class="ml-1 text-ink-muted">
              (covered from {{ formatWhen(s.coveredFrom) }})
            </span>
            <span v-if="s.truncated" class="ml-1 text-warn">(hit scan cap)</span>
            <span v-if="s.sampledCap" class="ml-1 text-ink-muted">(system drops 10 pps cap)</span>
          </div>
        </div>

        <div class="space-y-2">
          <h3 class="group-title">Findings</h3>
          <p v-if="!findings.length" class="text-sm text-ink-muted" data-no-findings>
            No anomalies flagged by Ostiole's checks.
          </p>
          <ul v-else class="space-y-2">
            <li v-for="f in findings" :key="f.id" class="space-y-0.5" :data-finding="f.code">
              <div class="flex flex-wrap items-center gap-2">
                <span class="badge shrink-0" :class="levelMeta(f.level).tone">
                  {{ levelMeta(f.level).word }}
                </span>
                <span class="badge shrink-0">{{ SOURCE_LABEL[f.source] ?? f.source }}</span>
                <span class="font-medium">{{ f.title }}</span>
              </div>
              <p v-if="f.detail" class="text-sm break-words text-ink-muted">{{ f.detail }}</p>
            </li>
          </ul>
        </div>
      </div>
    </SectionCard>

    <SectionCard
      v-if="sharedActors.length || burstBuckets.length"
      title="Cross-Log Correlations"
      intro="Clients and bursts observed across multiple log layers."
      flush
    >
      <div v-if="sharedActors.length" class="overflow-x-auto">
        <table class="table">
          <thead>
            <tr>
              <th>Client</th>
              <th class="num">Firewall blocks</th>
              <th class="num">WAF blocked</th>
              <th class="num">WAF would-block</th>
              <th class="num">Proxy requests</th>
              <th class="num">4xx / 5xx</th>
              <th>Sites</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="a in sharedActors" :key="a.ip">
              <td class="font-mono text-code">{{ actorLabel(a.ip, a.device) }}</td>
              <td class="num">{{ formatCount(a.fwBlocked ?? 0) }}</td>
              <td class="num">{{ formatCount(a.wafBlocked ?? 0) }}</td>
              <td class="num">{{ formatCount(a.wafWouldBlock ?? 0) }}</td>
              <td class="num">{{ formatCount(a.proxyRequests ?? 0) }}</td>
              <td class="num">
                {{ formatCount(a.proxy4xx ?? 0) }} / {{ formatCount(a.proxy5xx ?? 0) }}
              </td>
              <td class="font-mono text-code">{{ (a.sites ?? []).join(', ') || '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="burstBuckets.length" class="card-strip space-y-1">
        <p class="text-sm font-medium">Burst intervals</p>
        <ul class="space-y-1 text-sm text-ink-muted">
          <li v-for="b in burstBuckets" :key="b.from">
            <span class="font-mono text-code text-ink">{{ formatWhen(b.from) }}</span
            >: {{ formatCount(b.fwBlocked) }} firewall blocks,
            {{ formatCount(b.wafBlocked + b.wafWouldBlock) }} WAF hits,
            {{ formatCount(b.proxy5xx) }} proxy 5xx
          </li>
        </ul>
      </div>
    </SectionCard>

    <SectionCard v-if="fw" title="Firewall" flush>
      <div class="card-strip flex flex-wrap gap-x-6 gap-y-2 text-sm">
        <div>
          <span class="text-ink-muted">Total:</span>
          <strong class="ml-1 font-mono">{{ formatCount(fw.total) }}</strong>
        </div>
        <div>
          <span class="text-ink-muted">Blocked:</span>
          <strong class="ml-1 font-mono">{{ formatCount(fw.blocked) }}</strong>
        </div>
        <div>
          <span class="text-ink-muted">Allowed:</span>
          <strong class="ml-1 font-mono">{{ formatCount(fw.allowed) }}</strong>
        </div>
        <div v-if="fw.hasBaseline">
          <span class="text-ink-muted">Baseline blocked:</span>
          <strong class="ml-1 font-mono">{{ formatCount(fw.baselineBlocked ?? 0) }}</strong>
        </div>
      </div>

      <div v-if="(fw.topBlockedSources ?? []).length" class="overflow-x-auto">
        <table class="table">
          <thead>
            <tr>
              <th>Top blocked source</th>
              <th>Scope</th>
              <th class="num">Blocked</th>
              <th class="num">Ports</th>
              <th>Top kinds</th>
              <th>Top ports</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in fw.topBlockedSources" :key="s.ip">
              <td class="font-mono text-code">{{ actorLabel(s.ip, s.device) }}</td>
              <td>{{ s.scope || '—' }}</td>
              <td class="num">{{ formatCount(s.count) }}</td>
              <td class="num">{{ formatCount(s.distinctPorts) }}</td>
              <td class="font-mono text-code">{{ (s.topKinds ?? []).join(', ') || '—' }}</td>
              <td class="font-mono text-code">{{ (s.topPorts ?? []).join(', ') || '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else-if="fw.blocked === 0" class="card-strip text-sm text-ink-muted">
        No blocked firewall packets in window.
      </p>

      <div v-if="(fw.internalBlocked ?? []).length" class="overflow-x-auto border-t border-line">
        <table class="table">
          <thead>
            <tr>
              <th>Internal blocked source</th>
              <th>Scope</th>
              <th class="num">Blocked</th>
              <th class="num">Ports</th>
              <th>Top kinds</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in fw.internalBlocked" :key="s.ip">
              <td class="font-mono text-code">{{ actorLabel(s.ip, s.device) }}</td>
              <td>{{ s.scope || '—' }}</td>
              <td class="num">{{ formatCount(s.count) }}</td>
              <td class="num">{{ formatCount(s.distinctPorts) }}</td>
              <td class="font-mono text-code">{{ (s.topKinds ?? []).join(', ') || '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="(fw.topRules ?? []).length" class="overflow-x-auto border-t border-line">
        <table class="table">
          <thead>
            <tr>
              <th>Matched kind / rule</th>
              <th>Action</th>
              <th>Description</th>
              <th class="num">Count</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(r, idx) in fw.topRules" :key="idx">
              <td class="font-mono text-code">{{ r.ruleId ? `${r.kind}:${r.ruleId}` : r.kind }}</td>
              <td>{{ r.action || '—' }}</td>
              <td>{{ r.description || '—' }}</td>
              <td class="num">{{ formatCount(r.count) }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <details v-if="(fw.samples ?? []).length" class="card-strip border-t border-line">
        <summary class="cursor-pointer text-sm font-medium">
          Sample blocked packets ({{ fw.samples?.length }})
        </summary>
        <div class="mt-2 overflow-x-auto">
          <table class="table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Kind</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Proto / Port</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(s, idx) in fw.samples" :key="idx">
                <td class="when">{{ formatWhen(s.time) }}</td>
                <td class="font-mono text-code">
                  {{ s.ruleId ? `${s.kind}:${s.ruleId}` : s.kind }}
                </td>
                <td class="font-mono text-code">{{ s.src || '—' }}</td>
                <td class="font-mono text-code">{{ s.dst || '—' }}</td>
                <td class="font-mono text-code">
                  {{ s.proto || '—' }}<template v-if="s.dstPort">/{{ s.dstPort }}</template>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </details>
    </SectionCard>

    <SectionCard v-if="waf" title="Reverse Proxy WAF" flush>
      <div class="card-strip flex flex-wrap gap-x-6 gap-y-2 text-sm">
        <div>
          <span class="text-ink-muted">Total:</span>
          <strong class="ml-1 font-mono">{{ formatCount(waf.total) }}</strong>
        </div>
        <div>
          <span class="text-ink-muted">Blocked:</span>
          <strong class="ml-1 font-mono">{{ formatCount(waf.blocked) }}</strong>
        </div>
        <div>
          <span class="text-ink-muted">Would block:</span>
          <strong class="ml-1 font-mono">{{ formatCount(waf.wouldBlock) }}</strong>
        </div>
        <div>
          <span class="text-ink-muted">Matched:</span>
          <strong class="ml-1 font-mono">{{ formatCount(waf.matched) }}</strong>
        </div>
      </div>

      <div v-if="(waf.bySite ?? []).length" class="overflow-x-auto">
        <table class="table">
          <thead>
            <tr>
              <th>Site</th>
              <th>WAF mode</th>
              <th class="num">Blocked</th>
              <th class="num">Would block</th>
              <th class="num">Matched</th>
              <th class="num">Clients</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in waf.bySite" :key="s.site">
              <td class="font-mono text-code">{{ s.site }}</td>
              <td>{{ s.wafMode || '—' }}</td>
              <td class="num">{{ formatCount(s.blocked) }}</td>
              <td class="num">{{ formatCount(s.wouldBlock) }}</td>
              <td class="num">{{ formatCount(s.matched) }}</td>
              <td class="num">{{ formatCount(s.distinctClients) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else-if="waf.total === 0" class="card-strip text-sm text-ink-muted">
        No WAF events in window.
      </p>

      <div v-if="(waf.topRules ?? []).length" class="overflow-x-auto border-t border-line">
        <table class="table">
          <thead>
            <tr>
              <th>Rule</th>
              <th>Message</th>
              <th class="num">Count</th>
              <th class="num">Blocked</th>
              <th class="num">Clients</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in waf.topRules" :key="r.id">
              <td class="font-mono text-code">{{ r.id }}</td>
              <td>{{ r.message || '—' }}</td>
              <td class="num">{{ formatCount(r.count) }}</td>
              <td class="num">{{ formatCount(r.blocked) }}</td>
              <td class="num">{{ formatCount(r.distinctClients) }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <details v-if="(waf.samples ?? []).length" class="card-strip border-t border-line">
        <summary class="cursor-pointer text-sm font-medium">
          Sample WAF events ({{ waf.samples?.length }})
        </summary>
        <div class="mt-2 overflow-x-auto">
          <table class="table">
            <thead>
              <tr>
                <th>Logged</th>
                <th>Site</th>
                <th>Client</th>
                <th>Verdict</th>
                <th>Request</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(s, idx) in waf.samples" :key="idx">
                <td class="when">{{ formatWhen(s.time) }}</td>
                <td class="font-mono text-code">{{ s.site || '—' }}</td>
                <td class="font-mono text-code">{{ s.client || '—' }}</td>
                <td>{{ s.verdict }}</td>
                <td class="font-mono text-code break-all">{{ s.method }} {{ s.uri }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </details>
    </SectionCard>

    <SectionCard v-if="req" title="Proxy Requests" flush>
      <div class="card-strip flex flex-wrap gap-x-6 gap-y-2 text-sm">
        <div>
          <span class="text-ink-muted">Total:</span>
          <strong class="ml-1 font-mono">{{ formatCount(req.total) }}</strong>
        </div>
        <div>
          <span class="text-ink-muted">2xx / 3xx:</span>
          <strong class="ml-1 font-mono">
            {{ formatCount(req.status2xx) }} / {{ formatCount(req.status3xx) }}
          </strong>
        </div>
        <div>
          <span class="text-ink-muted">4xx:</span>
          <strong class="ml-1 font-mono">{{ formatCount(req.status4xx) }}</strong>
        </div>
        <div>
          <span class="text-ink-muted">5xx:</span>
          <strong class="ml-1 font-mono">{{ formatCount(req.status5xx) }}</strong>
        </div>
        <div>
          <span class="text-ink-muted">Transferred:</span>
          <strong class="ml-1 font-mono">{{ formatBytes(req.bytesTotal) }}</strong>
        </div>
      </div>

      <div v-if="(req.sites ?? []).length" class="overflow-x-auto">
        <table class="table">
          <thead>
            <tr>
              <th>Site</th>
              <th class="num">Total</th>
              <th class="num">4xx</th>
              <th class="num">5xx</th>
              <th class="num">Slow (&ge;2 s)</th>
              <th class="num">Peak</th>
              <th class="num">Bytes</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in req.sites" :key="s.site">
              <td class="font-mono text-code">{{ s.site }}</td>
              <td class="num">{{ formatCount(s.total) }}</td>
              <td class="num">{{ formatCount(s.s4xx) }}</td>
              <td class="num">{{ formatCount(s.s5xx) }}</td>
              <td class="num">{{ formatCount(s.slowCount) }}</td>
              <td class="num">{{ msText(s.maxDurationMs) }}</td>
              <td class="num">{{ formatBytes(s.bytes) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else-if="req.total === 0" class="card-strip text-sm text-ink-muted">
        No proxy requests in window.
      </p>

      <div v-if="(req.topErrorPaths ?? []).length" class="overflow-x-auto border-t border-line">
        <table class="table">
          <thead>
            <tr>
              <th>Site</th>
              <th>Error path</th>
              <th class="num">Status</th>
              <th>By</th>
              <th class="num">Count</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(p, idx) in req.topErrorPaths" :key="idx">
              <td class="font-mono text-code">{{ p.site || '—' }}</td>
              <td class="font-mono text-code break-all">{{ p.method }} {{ p.path }}</td>
              <td class="num">{{ p.status }}</td>
              <td>{{ p.by || '—' }}</td>
              <td class="num">{{ formatCount(p.count) }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="(req.slowPaths ?? []).length" class="overflow-x-auto border-t border-line">
        <table class="table">
          <thead>
            <tr>
              <th>Site</th>
              <th>Slow path (&ge;2 s)</th>
              <th class="num">Count</th>
              <th class="num">Avg</th>
              <th class="num">Peak</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(p, idx) in req.slowPaths" :key="idx">
              <td class="font-mono text-code">{{ p.site || '—' }}</td>
              <td class="font-mono text-code break-all">{{ p.method }} {{ p.path }}</td>
              <td class="num">{{ formatCount(p.count) }}</td>
              <td class="num">{{ msText(p.avgDurationMs) }}</td>
              <td class="num">{{ msText(p.maxDurationMs) }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div
        v-if="(req.unmatchedHosts ?? []).length"
        class="card-strip border-t border-line space-y-1"
      >
        <p class="text-sm font-medium">Unmatched hostnames</p>
        <p class="font-mono text-code text-ink-muted">
          {{ req.unmatchedHosts?.map((h) => `${h.key} (${formatCount(h.count)})`).join(', ') }}
        </p>
      </div>

      <details v-if="(req.samples ?? []).length" class="card-strip border-t border-line">
        <summary class="cursor-pointer text-sm font-medium">
          Sample anomalous requests ({{ req.samples?.length }})
        </summary>
        <div class="mt-2 overflow-x-auto">
          <table class="table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Site / Host</th>
                <th>Client</th>
                <th>Request</th>
                <th class="num">Status</th>
                <th class="num">Duration</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(s, idx) in req.samples" :key="idx">
                <td class="when">{{ formatWhen(s.time) }}</td>
                <td class="font-mono text-code">{{ s.site || s.host || '—' }}</td>
                <td class="font-mono text-code">{{ s.client || '—' }}</td>
                <td class="font-mono text-code break-all">{{ s.method }} {{ s.path }}</td>
                <td class="num">{{ s.status }}</td>
                <td class="num">{{ msText(s.durationMs) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </details>
    </SectionCard>
  </div>
</template>
