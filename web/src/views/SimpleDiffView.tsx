import { BdiText, CodeText, plainText } from "../bidi";
import { type MessageKey, renderMessage, t } from "../messages";
import type { SimpleDiffData, Tone } from "../types";

type DiffLineMeta = readonly [labelKey: MessageKey, sign: string, tone: Tone];

const CONTEXT_LINE: DiffLineMeta = ["contextLine", " ", "neutral"];

const DIFF_LINES = new Map<string, DiffLineMeta>([
  ["add", ["addedLine", "+", "positive"]],
  ["remove", ["removedLine", "−", "negative"]],
  ["context", CONTEXT_LINE],
]);

export function SimpleDiffView({ diff }: { diff: SimpleDiffData }) {
  const hunks = diff.hunks ?? [];
  let additions = 0;
  let deletions = 0;
  for (const hunk of hunks) {
    for (const line of hunk.lines) {
      if (line.kind === "add") additions++;
      else if (line.kind === "remove") deletions++;
    }
  }

  return (
    <section
      class="card diff"
      role="region"
      aria-label={t("diff", { path: plainText(diff.path) })}
    >
      <h2>{renderMessage("diff", { path: <CodeText value={diff.path} /> })}</h2>
      <p>{t("diffSummary", { additions, deletions })}</p>
      {hunks.length > 0 ? (
        hunks.map((hunk, hunkIndex) => (
          <div key={hunkIndex}>
            <h3>
              <code>
                <BdiText value={hunk.header} />
              </code>
            </h3>
            {hunk.lines.length > 0 ? (
              <ul class="diff-lines" role="list">
                {hunk.lines.map((line, lineIndex) => {
                  const [labelKey, sign, tone] =
                    DIFF_LINES.get(line.kind) ?? CONTEXT_LINE;
                  const number =
                    (line.kind === "remove"
                      ? line.oldLine
                      : (line.newLine ?? line.oldLine)) ?? "";
                  return (
                    <li key={lineIndex} class={`diff-line state-${tone}`}>
                      <span class="sr-only">
                        {t(labelKey, { number })}:{" "}
                      </span>
                      <span aria-hidden="true">{line.oldLine ?? ""}</span>
                      <span aria-hidden="true">{line.newLine ?? ""}</span>
                      <span aria-hidden="true">{sign}</span>
                      <code>
                        <BdiText value={line.text ?? ""} />
                      </code>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <p>{t("noDiff")}</p>
            )}
          </div>
        ))
      ) : (
        <p>{t("noDiff")}</p>
      )}
    </section>
  );
}
