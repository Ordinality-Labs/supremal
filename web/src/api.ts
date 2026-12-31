export interface DataAge {
  observed_at_ms: number | null;
  now_ms: number;
  age_ms: number | null;
  age_label: string;
  stale: boolean;
  offline: boolean;
}

export interface UntrustedText {
  trust: string;
  source: string;
  text: string;
  truncated: boolean;
}

export interface Envelope<T> {
  schema: string;
  command: string;
  ok: boolean;
  data: T;
}

export interface TrunkCheckView {
  name: string;
  verdict: string;
  basis: string;
  reason?: string;
  commit?: string;
  tree?: string;
  observed_at_ms?: number;
  age_label: string;
  diagnostic?: UntrustedText;
}

export interface TrunkBreakageView {
  check: string;
  first_bad_commit?: string;
  landing_pr?: number;
  batch_number?: number;
  check_ran_in_batch: boolean;
  search_strategy: string;
  probes: number;
}

export interface CheckExposureView {
  check_name: string;
  skip_paths: string[];
}

export interface TrunkData {
  health: string;
  host_gate: string;
  trunk_commit?: string;
  checks: TrunkCheckView[];
  reason: string;
  breakage?: TrunkBreakageView;
  exposure: CheckExposureView[];
  data_age: DataAge;
}

export interface NextItemView {
  change_id: string;
  pr_number?: number;
  title: UntrustedText;
  step: string;
  reason_code: string;
  message: string;
  actor: string;
  rule_order: number;
  do_not_push: boolean;
  queued: boolean;
  revision?: string;
  evidence_age_ms: number;
  age_label: string;
}

export interface NextData {
  items: NextItemView[];
  total: number;
  shown: number;
  partial: boolean;
  data_age: DataAge;
}

export interface TimelineEventView {
  kind: string;
  summary: string;
  status: string;
  revision?: string;
  occurred_at_ms?: number;
  age_label: string;
  detail?: UntrustedText;
}

export interface WhyData {
  change: string;
  pr_number?: number;
  title?: UntrustedText;
  step: string;
  reason_code: string;
  message: string;
  actor: string;
  do_not_push: boolean;
  evidence_age_ms: number;
  age_label: string;
  conflict_paths: string[];
  timeline: TimelineEventView[];
  untrusted_context: UntrustedText[];
  data_age: DataAge;
}

export interface FailureSignatureView {
  check: string;
  kind: string;
  subject: string;
}

export interface IncidentView {
  id: string;
  status: string;
  signature: FailureSignatureView;
  attribution: string;
  first_bad_commit?: string;
  landing_pr?: number;
  repairing_change?: string;
  opened_at_ms?: number;
  age_label: string;
  diagnostic?: UntrustedText;
}

export interface IncidentData {
  open_incidents: IncidentView[];
  data_age: DataAge;
}

function getSessionToken(): string {
  const meta = document.querySelector('meta[name="supremal-token"]');
  return meta?.getAttribute('content') ?? '';
}

async function fetchApi<T>(path: string): Promise<T> {
  const token = getSessionToken();
  const res = await fetch(path, {
    method: 'GET',
    headers: {
      Accept: 'application/json',
      'X-Supremal-Token': token,
    },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${path}`);
  }
  const env = (await res.json()) as Envelope<T>;
  return env.data;
}

export const api = {
  trunk: () => fetchApi<TrunkData>('/api/v1/trunk'),
  incidents: () => fetchApi<IncidentData>('/api/v1/incidents'),
  next: () => fetchApi<NextData>('/api/v1/next'),
  why: (changeId: string) =>
    fetchApi<WhyData>(`/api/v1/why/${encodeURIComponent(changeId)}`),
};
