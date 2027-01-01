import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..", "..");
const BASE_UI_VIEW_PATH = resolve(REPO_ROOT, "fixtures", "ui-view.json");

function loadBaseSnapshot() {
  return JSON.parse(readFileSync(BASE_UI_VIEW_PATH, "utf8"));
}

function buildHunkLines(lineCount, fileIndex) {
  const lines = [];
  let oldLine = 1;
  let newLine = 1;
  let additions = 0;
  let deletions = 0;

  for (let i = 0; i < lineCount; i++) {
    const slot = i % 6;
    if (slot === 0 || slot === 3) {
      lines.push({
        kind: "context",
        old_line: oldLine++,
        new_line: newLine++,
        text: `    let metric_${fileIndex}_${i} = compute_window(state, ${i});`,
      });
    } else if (slot === 1) {
      deletions++;
      lines.push({
        kind: "removed",
        old_line: oldLine++,
        text: `    let legacy_${fileIndex}_${i} = slow_render_path(rows, ${i});`,
      });
    } else {
      additions++;
      lines.push({
        kind: "added",
        new_line: newLine++,
        text: `    let fast_${fileIndex}_${i} = bounded_window_row(rows, ${i}, /*stride*/ 28);`,
      });
    }
  }

  return { lines, additions, deletions, oldCount: oldLine - 1, newCount: newLine - 1 };
}

function buildTextFile(path, lineCount, fileIndex, hunkSize = 500) {
  const { lines, additions, deletions } = buildHunkLines(lineCount, fileIndex);
  const hunks = [];
  let offset = 0;
  while (offset < lines.length) {
    const slice = lines.slice(offset, offset + hunkSize);
    const firstOld = slice.find(line => line.old_line != null)?.old_line ?? 1;
    const firstNew = slice.find(line => line.new_line != null)?.new_line ?? 1;
    const oldSpan = slice.filter(line => line.old_line != null).length;
    const newSpan = slice.filter(line => line.new_line != null).length;
    hunks.push({
      header: `@@ -${firstOld},${oldSpan} +${firstNew},${newSpan} @@ fn diff_section_${hunks.length}()`,
      lines: slice,
    });
    offset += hunkSize;
  }

  return {
    path,
    file_kind: "text",
    additions,
    deletions,
    hunks,
  };
}

/**
 * Generates a deterministic 500-file diff snapshot compatible with `sup ui --input`.
 */
export function build500FilesSnapshot() {
  const base = loadBaseSnapshot();
  const files = Array.from({ length: 500 }, (_, i) => {
    const id = String(i).padStart(3, "0");
    return buildTextFile(`crates/forge-bench/src/module_${id}.rs`, 30, i, 30);
  });

  return {
    ...base,
    diff: {
      base_rev: "base-500-files-0001",
      head_rev: "head-500-files-0002",
      files,
      comments: [
        {
          author: "reviewer",
          body: "Verify bounded DOM mounting across 500 files.",
          placement: {
            kind: "current",
            path: files[0].path,
            line: 2,
            side: "new",
          },
        },
      ],
    },
  };
}

/**
 * Generates a deterministic 10,000-line single-file diff snapshot compatible with `sup ui --input`.
 */
export function build10000LinesSnapshot() {
  const base = loadBaseSnapshot();
  const largeFile = buildTextFile("crates/forge-bench/src/large_diff.rs", 10_000, 0, 500);

  return {
    ...base,
    diff: {
      base_rev: "base-10000-lines-0001",
      head_rev: "head-10000-lines-0002",
      files: [largeFile],
      comments: [
        {
          author: "reviewer",
          body: "Verify smooth scrolling across 10,000 diff lines.",
          placement: {
            kind: "current",
            path: largeFile.path,
            line: 3,
            side: "new",
          },
        },
      ],
    },
  };
}

export const FIXTURE_BUILDERS = {
  "500-files": build500FilesSnapshot,
  "10000-lines": build10000LinesSnapshot,
};
