import type { ComponentChildren } from "preact";
import { BIDI, BdiText, CodeText, plainText } from "../bidi";
import { type MessageKey, renderMessage, t } from "../messages";
import {
  batchRanLabel,
  FieldList,
  SectionHeading,
  StatusLabel,
  verdictInfo,
} from "../status";
import { FormattedAge } from "../time";
import type { SourceAttributed, TrunkViewData } from "../types";

export interface TrunkViewProps {
  data: TrunkViewData | null | undefined;
  now?: number;
  showUtc?: boolean;
}

function sourceFields(
  row: SourceAttributed,
  now: number,
  showUtc: boolean,
): ReadonlyArray<readonly [MessageKey, ComponentChildren]> {
  return [
    ["account", <BdiText value={row.account} />],
    ["repository", <BdiText value={row.repository} />],
    ["reason", <BdiText value={row.reason} />],
    ["age", <FormattedAge timestamp={row.age} now={now} showUtc={showUtc} />],
  ];
}

function TrunkSection<T>({
  idKey,
  rows,
  emptyKey,
  renderRow,
}: {
  idKey: MessageKey;
  rows: readonly T[];
  emptyKey: MessageKey;
  renderRow: (row: T) => ComponentChildren;
}) {
  return (
    <section class="card" aria-labelledby={`${idKey}-heading`}>
      <SectionHeading idKey={idKey} />
      {rows.length > 0 ? (
        <ul class="rows" role="list">
          {rows.map((row, index) => (
            <li key={index}>{renderRow(row)}</li>
          ))}
        </ul>
      ) : (
        <p class="muted">{t(emptyKey)}</p>
      )}
    </section>
  );
}

export function TrunkView({
  data,
  now = Date.now(),
  showUtc = false,
}: TrunkViewProps) {
  if (!data || data.data_status === "empty") return null;

  const checks = data.checks ?? [];
  const breakages = data.breakages ?? [];
  const exposure = data.exposure ?? [];

  return (
    <>
      <TrunkSection
        idKey="verdicts"
        rows={checks}
        emptyKey="noChecks"
        renderRow={check => {
          const [vKey, vGlyph, vTone] = verdictInfo(check.verdict);
          return (
            <>
              <h3>
                <BdiText value={check.name} />
              </h3>
              <StatusLabel labelKey={vKey} glyph={vGlyph} tone={vTone} />
              <FieldList entries={sourceFields(check, now, showUtc)} />
              {check.history.length > 0 ? (
                <ul
                  class="history"
                  role="list"
                  aria-label={t("recentHistory")}
                >
                  {check.history.map((entry, index) => {
                    const [eKey, eGlyph, eTone] = verdictInfo(entry.verdict);
                    const verdictText = t(eKey);
                    const shortCommit =
                      entry.commit.search(BIDI) < 0
                        ? Array.from(entry.commit).slice(0, 12).join("")
                        : entry.commit;
                    return (
                      <li
                        key={index}
                        class={`history-mark state-${eTone}`}
                        title={t("commitTitle", {
                          commit: plainText(entry.commit),
                          verdict: verdictText,
                        })}
                      >
                        <span class="history-visible" aria-hidden="true">
                          <CodeText value={shortCommit} /> {eGlyph}{" "}
                          {verdictText}
                        </span>
                        <span class="sr-only">
                          {renderMessage("commitHistoryItem", {
                            commit: <BdiText value={entry.commit} />,
                            verdict: verdictText,
                            age: <FormattedAge timestamp={entry.age} now={now} />,
                          })}
                        </span>
                        <span class="history-time" aria-hidden="true">
                          <FormattedAge
                            timestamp={entry.age}
                            now={now}
                            showUtc={showUtc}
                          />
                        </span>
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <p class="meta">{t("noRecentCommits")}</p>
              )}
            </>
          );
        }}
      />

      <TrunkSection
        idKey="breakages"
        rows={breakages}
        emptyKey="noBreakages"
        renderRow={entry => (
          <>
            <h3>
              {renderMessage("incidentHeading", {
                id: <BdiText value={entry.id} />,
              })}
            </h3>
            <FieldList
              entries={[
                ["check", <BdiText value={entry.check} />],
                ["culprit", <CodeText value={entry.culprit_landing} />],
                ["batch", <CodeText value={entry.batch} />],
                ["batchRan", batchRanLabel(entry.batch_ran_check)],
                ["repairingChange", <CodeText value={entry.repairing_change} />],
                ["status", <BdiText value={entry.status} />],
                ...sourceFields(entry, now, showUtc),
              ]}
            />
          </>
        )}
      />

      <TrunkSection
        idKey="exposure"
        rows={exposure}
        emptyKey="noExposure"
        renderRow={entry => {
          const pathsNode: ComponentChildren =
            entry.skipped_paths.length > 0
              ? entry.skipped_paths.flatMap((path, index) => [
                  index > 0 ? ", " : null,
                  <CodeText key={index} value={path} />,
                ])
              : t("noneRecorded");
          return (
            <>
              <h3>
                <BdiText value={entry.check} />
              </h3>
              <FieldList
                entries={[
                  ["skippedPaths", pathsNode],
                  ...sourceFields(entry, now, showUtc),
                ]}
              />
            </>
          );
        }}
      />
    </>
  );
}
