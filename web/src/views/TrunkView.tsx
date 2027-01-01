import { INVISIBLE_CONTROL, BidiText, CodeText, MessageText, plainText } from "../components/BidiText";
import { Card } from "../components/Card";
import { MetadataGrid, type MetadataEntry } from "../components/MetadataGrid";
import { BreakageStatusBadge, StatusBadge, verdictDescriptor } from "../components/StatusBadge";
import { Timestamp } from "../components/Timestamp";
import { t } from "../messages";
import type { TrunkData } from "../types";

function batchRanText(value: boolean | null | undefined): string {
  return t(value === true ? "yes" : value === false ? "no" : "unknown");
}

function sourceFields(
  row: { account: string | null; repository: string | null; reason: string | null; age: number | null },
  now: number,
  showUtc: boolean,
): MetadataEntry[] {
  return [
    ["account", <BidiText value={row.account} />],
    ["repository", <BidiText value={row.repository} />],
    ["reason", <BidiText value={row.reason} />],
    ["age", <Timestamp timestamp={row.age} now={now} showUtc={showUtc} />],
  ];
}

export interface TrunkViewProps {
  data: TrunkData | null | undefined;
  now?: number;
  showUtc?: boolean;
}

export function TrunkView({ data, now = Date.now(), showUtc = false }: TrunkViewProps) {
  if (!data || data.data_status === "empty") return null;

  return (
    <>
      <Card labelledBy="verdicts-heading">
        <h2 id="verdicts-heading" tabIndex={-1}>
          {t("verdicts")}
        </h2>
        {data.checks.length > 0 ? (
          <ul class="rows" role="list">
            {data.checks.map((check, checkIndex) => {
              const checkVerdict = verdictDescriptor(check.verdict);
              return (
                <li key={`${check.name}-${checkIndex}`}>
                  <h3>
                    <BidiText value={check.name} />
                  </h3>
                  <StatusBadge messageKey={checkVerdict.key} glyph={checkVerdict.glyph} tone={checkVerdict.tone} />
                  <MetadataGrid entries={sourceFields(check, now, showUtc)} />
                  {check.history.length > 0 ? (
                    <ul class="history" role="list" aria-label={t("recentHistory")}>
                      {check.history.map((entry, historyIndex) => {
                        const histVerdict = verdictDescriptor(entry.verdict);
                        const verdictText = t(histVerdict.key);
                        const shortCommit =
                          entry.commit.search(INVISIBLE_CONTROL) < 0
                            ? Array.from(entry.commit).slice(0, 12).join("")
                            : entry.commit;
                        return (
                          <li
                            key={`${entry.commit}-${historyIndex}`}
                            class={`history-mark state-${histVerdict.tone}`}
                            title={t("commitTitle", { commit: plainText(entry.commit), verdict: verdictText })}
                          >
                            <span class="history-visible" aria-hidden="true">
                              <CodeText value={shortCommit} /> {`${histVerdict.glyph} ${verdictText}`}
                            </span>
                            <span class="sr-only">
                              <MessageText
                                messageKey="commitHistoryItem"
                                params={{
                                  commit: entry.commit,
                                  verdict: verdictText,
                                  age: () => <Timestamp timestamp={entry.age} now={now} showUtc={false} />,
                                }}
                              />
                            </span>
                            <span class="history-time" aria-hidden="true">
                              <Timestamp timestamp={entry.age} now={now} showUtc={showUtc} />
                            </span>
                          </li>
                        );
                      })}
                    </ul>
                  ) : (
                    <p class="meta">{t("noRecentCommits")}</p>
                  )}
                </li>
              );
            })}
          </ul>
        ) : (
          <p class="muted">{t("noChecks")}</p>
        )}
      </Card>

      <Card labelledBy="breakages-heading">
        <h2 id="breakages-heading" tabIndex={-1}>
          {t("breakages")}
        </h2>
        {data.breakages.length > 0 ? (
          <ul class="rows" role="list">
            {data.breakages.map((entry, index) => (
              <li key={`${entry.id}-${index}`}>
                <h3>
                  <MessageText messageKey="incidentHeading" params={{ id: entry.id }} />
                </h3>
                <MetadataGrid
                  entries={[
                    ["check", <BidiText value={entry.check} />],
                    ["culprit", <CodeText value={entry.culprit_landing} />],
                    ["batch", <CodeText value={entry.batch} />],
                    ["batchRan", batchRanText(entry.batch_ran_check)],
                    ["repairingChange", <CodeText value={entry.repairing_change} />],
                    ["status", <BreakageStatusBadge status={entry.status} />],
                    ...sourceFields(entry, now, showUtc),
                  ]}
                />
              </li>
            ))}
          </ul>
        ) : (
          <p class="muted">{t("noBreakages")}</p>
        )}
      </Card>

      <Card labelledBy="exposure-heading">
        <h2 id="exposure-heading" tabIndex={-1}>
          {t("exposure")}
        </h2>
        {data.exposure.length > 0 ? (
          <ul class="rows" role="list">
            {data.exposure.map((entry, index) => (
              <li key={`${entry.check}-${index}`}>
                <h3>
                  <BidiText value={entry.check} />
                </h3>
                <MetadataGrid
                  entries={[
                    [
                      "skippedPaths",
                      entry.skipped_paths.length > 0
                        ? entry.skipped_paths.map((path, pathIndex) => (
                            <span key={pathIndex}>
                              {pathIndex > 0 ? ", " : null}
                              <CodeText value={path} />
                            </span>
                          ))
                        : t("noneRecorded"),
                    ],
                    ...sourceFields(entry, now, showUtc),
                  ]}
                />
              </li>
            ))}
          </ul>
        ) : (
          <p class="muted">{t("noExposure")}</p>
        )}
      </Card>
    </>
  );
}
