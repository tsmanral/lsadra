import { isAxiosError } from 'axios';

/** One row of GET /api/dashboard/models. */
export interface ModelRecord {
  model_name: string;
  model_type?: string;
  event_count?: number;
  trained_at?: string;
  version?: string;
  is_stale?: boolean;
}

/** One PSI measurement from GET /api/dashboard/drift. */
export interface DriftPoint {
  feature_name: string;
  psi_value: number;
  is_drifted: boolean;
  measured_at: string;
}

/** GET /api/dashboard/drift, keyed by model name. */
export type DriftByModel = Partial<Record<string, DriftPoint[]>>;

/** The counters of GET /api/dashboard/stats that the dashboard pages read. */
export interface PipelineStats {
  normalized_events?: number;
  anomalies?: number;
  incidents?: number;
  devices?: number;
  model_registry?: number;
}

/** Body of a retrain or drift-run response. */
export interface ActionResult {
  status?: string;
  message?: string;
  detail?: string;
  events?: number;
}

/** The `data` of an axios-style response, or undefined. */
export const dataOf = <T,>(res: unknown): T | undefined =>
  (res as { data?: T } | null | undefined)?.data;

/** The API's `detail` field from an error response, if there is one. */
export const apiDetail = (err: unknown): string | undefined =>
  isAxiosError<{ detail?: string }>(err) ? err.response?.data?.detail : undefined;

/** The API's `detail`, else the error's own message, for an alert. */
export const errorDetail = (err: unknown): string => {
  if (isAxiosError<{ detail?: string }>(err)) {
    return err.response?.data?.detail || err.message;
  }
  return err instanceof Error ? err.message : String(err);
};

/** One row of GET /api/dashboard/devices (fields vary by collector). */
export interface DeviceRecord {
  id?: string;
  device_id?: string;
  hostname?: string;
  source_type?: string;
  os_type?: string;
  ip_address?: string;
  is_active?: boolean;
  status?: string;
  last_seen?: string;
  last_seen_at?: string;
}

/** One anomaly or incident row as the dashboard pages read it. */
export interface DetectionRecord {
  /** Numeric from the API; null for a streamed alert with no stored anomaly. */
  id?: string | number | null;
  incident_id?: string | number | null;
  playbook?: string | null;
  device_id?: string;
  source_ip?: string;
  severity?: string;
  severity_label?: string;
  severity_score?: number | null;
  threat_type?: string;
  attack_type?: string;
  type?: string;
  status?: string;
  created_at?: string;
  narrative?: string | null;
}

/** GET /api/dashboard/kpis. */
export interface DashboardKpis {
  total_events_24h?: number;
  total_anomalies_24h?: number;
  open_incidents?: number;
  closed_incidents?: number;
  active_devices?: number;
}

/** One row of GET /api/dashboard/events. */
export interface EventRecord {
  timestamp: string;
  event_type?: string;
  severity_label?: string;
  source_ip?: string;
  hostname?: string;
  raw_message?: string;
}
