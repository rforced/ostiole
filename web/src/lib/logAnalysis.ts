import type { ApiError } from '@/lib/api'
import type { AnalysisLevel } from '@/lib/types.gen'
import { refusal } from '@/stores/ai'

export type AnalysisWindow = '1h' | '6h' | '24h' | '7d'

export const ANALYSIS_WINDOWS: { value: AnalysisWindow; label: string }[] = [
  { value: '1h', label: 'Last hour' },
  { value: '6h', label: 'Last 6 hours' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
]

export const SOURCE_LABEL: Record<string, string> = {
  firewall: 'Firewall',
  waf: 'Reverse Proxy WAF',
  requests: 'Proxy Requests',
  'cross-log': 'Cross-log',
}

export const ANALYSIS_LEVELS: Record<AnalysisLevel, { word: string; tone: string }> = {
  warn: { word: 'Warning', tone: 'badge-warn' },
  info: { word: 'Info', tone: '' },
  ok: { word: 'OK', tone: 'badge-ok' },
}

export function levelMeta(level: AnalysisLevel | '' | undefined): { word: string; tone: string } {
  if (level && level in ANALYSIS_LEVELS) {
    return ANALYSIS_LEVELS[level]
  }
  return ANALYSIS_LEVELS.ok
}

const AI_FAILED: Record<string, string> = {
  auth: 'The endpoint refused the key.',
  quota: 'The endpoint says the account is out of credit.',
  upstream: 'The endpoint did not answer properly.',
  timeout: 'The endpoint did not answer in time.',
  model_unavailable: 'The endpoint does not know this model.',
  too_large: "The digest is larger than the model's context.",
  request_refused: 'The endpoint refused the request.',
  endpoint_refused: "This router does not send to the endpoint's address.",
  unknown_host: "The endpoint's name does not resolve.",
  canceled: 'The request was cancelled.',
  refused: "The model's provider declined to answer.",
  truncated_reply: 'The model ran out of room before it finished.',
  bad_reply: "The model's answer could not be used.",
}

/** One sentence explaining why an AI log analysis failed. */
export function analysisFailure(reason: string): string {
  return `The AI analysis could not be completed. ${AI_FAILED[reason] ?? 'The reason is not known.'}`
}

/** User-facing message for a refused log analysis request. */
export function analysisRefusal(e: ApiError): string {
  if (e.status === 404) return 'That log analysis is no longer kept.'
  return refusal(e, 'Too many log analyses')
}

export function windowLabel(win: string): string {
  return ANALYSIS_WINDOWS.find((w) => w.value === win)?.label ?? win
}
