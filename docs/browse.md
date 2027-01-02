# Read a local repository (ORD-76)

`sup browse` reads committed Git objects from an ordinary or bare repository.
It creates no checkout, changes no refs or index, and runs no repository
hooks, content filters, text converters or generators. Git lazy fetching and
network protocols are disabled. Source text stays data; Markdown, HTML and
notebooks are not executed or rendered by these commands.

```sh
sup browse refs --repo . --json
sup browse tree --repo . --rev main --json
sup browse tree --repo . --rev main --path crates --json
sup browse file --repo . --rev main --path README.md --json
sup browse history --repo . --rev main --path README.md --limit 20 --json
sup browse blame --repo . --rev main --path README.md --start-line 1 --limit 50 --json
sup browse search --repo . --rev main --query "Supremal" --path crates --ignore-case --json
```

The revision defaults to `HEAD` and is resolved once to a complete commit ID.
Every result includes that pinned `revision`; use it for subsequent requests
and pagination. An old revision and path continue to address the same content
after a branch moves or the file is renamed. Replacement refs and local grafts cannot substitute
different content for the pinned commit. Blame uses original commit authors and
subjects, ignoring dirty mailmaps and local revision-exclusion configuration.
Both SHA-1 and SHA-256 repositories
are supported. Paths are relative to the repository root, including when
`--repo` points to a working-copy subdirectory.

Blame of an empty committed file at line one returns a complete empty page.
Missing paths and line ranges beyond the file remain errors.

History follows file renames. Continue with the returned `next_skip` as
`--skip N`, using the same pinned revision and path. Blame returns `next_line`
for `--start-line N`. These cursors are null when there is no next page or no
complete record fits. If an output byte limit prevents progress, increase
`--max-bytes` within its bound rather than treating an empty partial page as
the end of history. Rename-aware history walks preceding records before
applying the offset, so large offsets can exhaust the output or time budget.

## Paths and raw files

Tree entries include a display `path`, exact hexadecimal `path_hex`, and
`path_utf8`. The display form is not a round-trip address for invalid UTF-8.
Pass `--path-hex HEX` instead of `--path PATH` to address byte filenames or
names beginning with a dash. On Unix, tree, file, history and blame preserve
those bytes. Platforms whose process API cannot pass an invalid UTF-8 path to
Git return an explicit error for such requests. A symlink is shown as its
stored target text; it is never followed. Gitlinks are listed without cloning
or entering the submodule.

Normal JSON/text views apply the existing redactor to display text and file
content. Exact object IDs and path byte addresses remain repository data.
Binary content is not placed in the JSON `content` field. To copy exact bytes,
including binary content, request a raw download explicitly:

```sh
sup browse file --repo . --rev COMMIT --path image.png --raw > image.png
```

Raw mode emits literal file bytes without redaction or a JSON envelope.
Always check the exit status: a limited raw download may already have written
a prefix. `--raw` is limited to file reads and cannot be combined with `--json`.
Without either flag, results are pretty-printed as JSON data with control
characters escaped. `--json` adds the normal `ordinality.forge.v1` envelope.
All structured results identify repository data as untrusted.

## Bounds and derived files

Defaults are 100 items, 1 MiB of command output and a shared five-second Git
request budget. `--limit` accepts 1–1,000 items and `--max-bytes` accepts
1–16,777,216 bytes. Commit/path lookup metadata has separate small bounds.
Limits constrain captured output and elapsed Git request time, not Git's
process memory. A bounded prefix exits **2**, sets `truncated: true`, and has
`ok: false` in the JSON envelope. Complete reads exit **0**; failed reads exit
**1**; bad arguments exit **64**. Partial tree entries, history fields and
blame records are not presented as complete records.

Tree/file results mark files declared in the pinned `.supremal.json` as
`derived`. A missing configuration means no declared derived files. Invalid,
oversized or unavailable configuration gives `derived_status: "unknown"` and
null derived flags. Configuration commands are parsed but never run.

## Verification and remaining scope

```sh
cargo test --locked -p forge-git --test browse
cargo test --locked -p forge-git browse::
cargo test --locked -p forge-cli --test browse
```

Tests exercise the actual CLI and real ordinary/bare Git objects, immutable
revisions, rename-aware history pagination, blame, SHA-256, byte filenames,
symlinks, hostile text converters/filters, replacement refs, explicit partial
results and source checkout preservation. A private process-capture test
checks output limits and timeout cleanup without executing repository code.

This delivers the local reader portion of ORD-76. Use the existing `sup diff`
for revision comparisons. Hosted repository pages and authorization, rich
rendering, archive downloads, editor integration, generated-file detection
beyond declared rules, and measured performance on Ordinality's largest
history remain separate work. This does not claim the complete ORD-76
acceptance criteria or live hosted support.
