export type DataStatus = "ready" | "empty" | "partial" | "offline";

export type ChangeBucket = "decide" | "repair" | "wait" | "unknown";

export type TrunkHealth = "working" | "broken" | "unknown";

export type CheckVerdict = "pass" | "fail" | "not_evaluated";

export type Tone = "positive" | "negative" | "caution" | "neutral";

export type ViewKey = "landing" | "trunk" | "reviews" | "repositories";

export interface StatusBearing {
  data_status?: DataStatus;
  missing_sources?: readonly string[];
}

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
  changes: readonly ChangeRow[];
}

export interface TrunkSummary {
  verdict: TrunkHealth | string;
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

export interface LandingViewData extends StatusBearing {
  trunk?: TrunkSummary | null;
  open_incident?: OpenIncidentView | null;
  groups?: readonly ChangeGroup[];
}

export interface CommitHistoryEntry {
  commit: string;
  verdict: CheckVerdict | string;
  age: number | null;
}

export interface SourceAttributed {
  account: string;
  repository: string;
  reason: string;
  age: number | null;
}

export interface CheckView extends SourceAttributed {
  name: string;
  verdict: CheckVerdict | string;
  history: readonly CommitHistoryEntry[];
}

export interface BreakageView extends SourceAttributed {
  id: string;
  check: string;
  culprit_landing: string | null;
  batch: string | null;
  batch_ran_check: boolean | null;
  repairing_change: string | null;
  status: string;
}

export interface ExposureView extends SourceAttributed {
  check: string;
  skipped_paths: readonly string[];
}

export interface TrunkViewData extends StatusBearing {
  checks?: readonly CheckView[];
  breakages?: readonly BreakageView[];
  exposure?: readonly ExposureView[];
}

export interface SimpleDiffLine {
  kind: "add" | "remove" | "context" | string;
  oldLine?: number | null;
  newLine?: number | null;
  text?: string | null;
}

export interface SimpleDiffHunk {
  header: string;
  lines: readonly SimpleDiffLine[];
}

export interface SimpleDiffData {
  path: string;
  hunks?: readonly SimpleDiffHunk[];
}

export interface ReviewImageBlob {
  mime: string;
  data_base64: string;
  byte_size?: number;
  truncated?: boolean;
}

export interface ReviewDiffLine {
  kind: "added" | "removed" | "context" | "moved_from" | "moved_to" | string;
  old_line?: number | null;
  new_line?: number | null;
  text?: string | null;
  group_id?: number | null;
  no_newline_at_eof?: boolean;
}

export interface ReviewDiffSplitRow {
  left?: ReviewDiffLine | null;
  right?: ReviewDiffLine | null;
}

export interface ReviewDiffHunk {
  header?: string;
  lines?: readonly ReviewDiffLine[];
  rows?: readonly ReviewDiffSplitRow[];
}

export interface ReviewDiffFile {
  path: string;
  old_path?: string | null;
  similarity?: number | null;
  file_kind?: "text" | "binary" | "image" | string;
  hunks?: readonly ReviewDiffHunk[];
  additions?: number;
  deletions?: number;
  byte_size?: number;
  collapsed_by_default?: boolean;
  derived_rule?: string | null;
  truncated?: boolean;
  truncation_reason?: string | null;
  image_old?: ReviewImageBlob | null;
  image_new?: ReviewImageBlob | null;
}

export interface ReviewCurrentPlacement {
  kind: "current";
  path: string;
  line: number;
  side: "old" | "new" | string;
}

export interface ReviewOutdatedPlacement {
  kind: "outdated";
  original_revision?: string | null;
  original_path?: string | null;
  original_line?: number | null;
  reason?: string | null;
}

export type ReviewCommentPlacement = ReviewCurrentPlacement | ReviewOutdatedPlacement;

export interface ReviewComment {
  author?: string | null;
  body?: string | null;
  placement?: ReviewCommentPlacement | null;
}

export interface ReviewDiffData {
  base_rev: string;
  head_rev: string;
  compared_against_rev?: string | null;
  trunk_changes_removed?: boolean;
  files?: readonly ReviewDiffFile[];
  comments?: readonly ReviewComment[];
}

export type RepositoryState = "active" | "archived" | "deleted" | string;
export type RepositoryVisibility = "private" | "public" | string;

export interface HostedRepository {
  id: string;
  owner: string;
  name: string;
  state: RepositoryState;
  visibility: RepositoryVisibility;
  description?: string | null;
  size_bytes: number;
  purge_after_ms?: number | null;
}

export interface RepositoriesViewData extends StatusBearing {
  actor?: string;
  items: readonly HostedRepository[];
}

export type RepositoryAction =
  | "create"
  | "show"
  | "rename"
  | "archive"
  | "unarchive"
  | "delete"
  | "restore";

export type RepositoryRequestTuple =
  | [url: string, method: "GET" | "DELETE"]
  | [url: string, method: "POST", payload: Record<string, unknown> | undefined];

export interface CommandItem {
  label: string;
  run: () => void;
}
