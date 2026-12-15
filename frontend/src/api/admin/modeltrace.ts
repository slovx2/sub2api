import { apiClient } from '../client'

export type ProbeProtocol = 'codex' | 'text'
export interface ModelTraceTarget { protocol: ProbeProtocol; model: string; expected_model: string }
export interface ModelTraceConfig {
  enabled: boolean
  account_mode: 'all' | 'selected'
  account_ids: number[]
  default_protocol: ProbeProtocol
  account_protocols: Record<number, ProbeProtocol>
  auto_schedule_account_ids: number[]
  targets: ModelTraceTarget[]
  interval_minutes: number
  concurrency: number
}
export interface ModelTraceDetail {
  protocol: ProbeProtocol | 'image' | 'bps'
  model: string
  expected_model: string
  upstream_model?: string
  status: 'pending' | 'success' | 'error'
  prediction?: string
  probability: number
  verdict: 'matched' | 'mismatched' | 'unknown' | 'pending'
  error?: string
  actual_reply?: string
  recheck?: boolean
  confirmed_match?: boolean
  finished_at: string
  bank_version: string
  matched_since: string | null
}
export interface ModelTraceHistoryEntry extends Omit<ModelTraceDetail, 'matched_since'> { id: number }
export interface ModelTraceHistoryPage { items: ModelTraceHistoryEntry[]; next_cursor?: string }
export const getModelTraceHistory = async (params: { account_id: number; protocol?: ProbeProtocol; model?: string; cursor?: string }) =>
  (await apiClient.get<ModelTraceHistoryPage>('/admin/modeltrace/history', { params })).data
export const testModelTrace = async (accountId: number, protocol: ProbeProtocol, model: string, signal: AbortSignal) =>
  (await apiClient.post<ModelTraceDetail>('/admin/modeltrace/test', { account_id: accountId, protocol, model }, { signal, timeout: protocol === 'text' ? 70000 : 610000 })).data
export interface ModelTraceSummary { enabled: boolean; running: boolean; auto_schedule: boolean; matched: number; mismatched: number; details: ModelTraceDetail[]; test_targets?: ModelTraceTarget[] }
export interface ModelTraceSettingsResponse { config: ModelTraceConfig; accounts: { id: number; name: string; type: string }[]; candidates: string[]; bank_version: string }
export const getModelTraceSettings = async () => (await apiClient.get<ModelTraceSettingsResponse>('/admin/settings/modeltrace')).data
export const saveModelTraceSettings = async (config: ModelTraceConfig) => (await apiClient.put<ModelTraceConfig>('/admin/settings/modeltrace', config)).data
export const runModelTrace = async () => (await apiClient.post<{ accepted: number; running: number; unavailable: number }>('/admin/modeltrace/run')).data
