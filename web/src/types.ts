import type { MessageKey } from "./messages";

export type DataStatus = "ready" | "empty" | "partial" | "offline";
export type StatusTone = "positive" | "negative" | "caution" | "neutral";
export type TrunkVerdict = "working" | "broken" | "unknown";
export type CheckVerdict = "pass" | "fail" | "not_evaluated";
export type ChangeBucket = "decide" | "repair" | "wait" | "unknown";

export interface ChangeRow {
  change: string;
  account: string;
  repository: string;
  reason: string;
  age: number | null;
}

export interface ChangeGroup {
  bucket: ChangeBucket;
  count?: number;
  changes: ChangeRow[];
}

export interface TrunkSummary {
  verdict: TrunkVerdict;
  branch: string | null;
  commit: string | null;
  passed: number;
  failed: number;
  not_evaluated: number;
  age: number | null;
}

export interface OpenIncidentView {
  id: string;
  check: string;
  culprit_landing: string | null;
  batch: string | null;
  batch_ran_check: boolean | null;
  affected_count: number | null;
  age: number | null;
}

export interface LandingData {
  data_status: DataStatus;
  missing_sources?: string[];
  trunk: TrunkSummary | null;
  open_incident: OpenIncidentView | null;
  groups: ChangeGroup[];
}

export interface CheckHistoryEntry {
  commit: string;
  verdict: CheckVerdict;
  age: number | null;
}

export interface TrunkCheckView {
  name: string;
  account: string | null;
  repository: string | null;
  reason: string | null;
  verdict: CheckVerdict;
  age: number | null;
  history: CheckHistoryEntry[];
}

export interface BreakageView {
  id: string;
  check: string;
  account: string | null;
  repository: string | null;
  reason: string | null;
  culprit_landing: string | null;
  batch: string | null;
  batch_ran_check: boolean | null;
  repairing_change: string | null;
  status: string;
  age: number | null;
}

export interface ExposureView {
  check: string;
  account: string | null;
  repository: string | null;
  skipped_paths: string[];
  reason: string;
  age: number | null;
}

export interface TrunkData {
  data_status: DataStatus;
  missing_sources?: string[];
  checks: TrunkCheckView[];
  breakages: BreakageView[];
  exposure: ExposureView[];
}

export interface DiffImageBlob {
  mime: string;
  data_base64: string;
  byte_size?: number;
  truncated?: boolean;
}

export interface DiffLine {
  kind?: "added" | "removed" | "context" | "moved_from" | "moved_to" | string;
  old_line?: number | null;
  new_line?: number | null;
  text?: string | null;
  group_id?: number | string | null;
  no_newline_at_eof?: boolean;
}

export interface DiffSplitRow {
  left?: DiffLine | null;
  right?: DiffLine | null;
}

export interface DiffHunk {
  header?: string | null;
  lines?: DiffLine[];
  rows?: DiffSplitRow[];
}

export interface DiffFile {
  path: string;
  old_path?: string | null;
  similarity?: number | null;
  file_kind?: "text" | "binary" | "image" | string;
  byte_size?: number;
  additions?: number;
  deletions?: number;
  collapsed_by_default?: boolean;
  derived_rule?: string | null;
  truncated?: boolean;
  truncation_reason?: string | null;
  image_old?: DiffImageBlob | null;
  image_new?: DiffImageBlob | null;
  hunks?: DiffHunk[];
}

export interface CurrentCommentPlacement {
  kind: "current";
  path: string;
  line: number;
  side: "old" | "new" | string;
}

export interface OutdatedCommentPlacement {
  kind: "outdated";
  original_revision?: string | null;
  original_path?: string | null;
  original_line?: number | string | null;
  reason?: string | null;
}

export interface ReviewComment {
  author?: string | null;
  body?: string | null;
  placement?: CurrentCommentPlacement | OutdatedCommentPlacement | null;
}

export interface ReviewDiffData {
  base_rev: string;
  head_rev: string;
  compared_against_rev?: string | null;
  trunk_changes_removed?: boolean;
  files?: DiffFile[];
  comments?: ReviewComment[];
}

export interface HostedRepository {
  id: string;
  owner: string;
  name: string;
  state: "active" | "archived" | "deleted" | string;
  visibility: "public" | "private" | string;
  description?: string | null;
  size_bytes: number;
  purge_after_ms?: number | null;
}

export interface RepositoriesData {
  data_status?: DataStatus;
  actor: string;
  items: HostedRepository[];
}

export type ViewId = "landing" | "trunk" | "reviews" | "repositories";

export interface ViewDefinition {
  id: ViewId;
  labelKey: MessageKey;
  shortcutKey: string;
  endpoint: string;
  sections: readonly MessageKey[];
}

export interface CommandItem {
  label: string;
  run: () => void;
}
