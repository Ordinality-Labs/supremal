import { BidiText, CodeText, MessageText } from "../components/BidiText";
import { Card } from "../components/Card";
import { MetadataGrid } from "../components/MetadataGrid";
import { Notice } from "../components/Notice";
import { StatusBadge, verdictDescriptor } from "../components/StatusBadge";
import { Timestamp } from "../components/Timestamp";
import { t, type MessageKey } from "../messages";
import type { ChangeBucket, LandingData, StatusTone } from "../types";

const BUCKETS: readonly (readonly [ChangeBucket, MessageKey, string, StatusTone])[] = [
  ["decide", "decide", "!", "caution"],
  ["repair", "repair", "×", "negative"],
  ["wait", "wait", "…", "neutral"],
  ["unknown", "unknownBucket", "?", "neutral"],
];

function batchRanText(value: boolean | null | undefined): string {
  return t(value === true ? "yes" : value === false ? "no" : "unknown");
}

export interface LandingViewProps {
  data: LandingData | null | undefined;
  now?: number;
  showUtc?: boolean;
}

export function LandingView({ data, now = Date.now(), showUtc = false }: LandingViewProps) {
  if (!data || data.data_status === "empty") return null;

  const trunk = data.trunk;
  const incident = data.open_incident;
  const groups = new Map(data.groups.map((group) => [group.bucket, group.changes]));
  const trunkVerdict = verdictDescriptor(trunk?.verdict);

  return (
    <>
      <div class="overview">
        <Notice
          as="section"
          tone={trunkVerdict.tone}
          labelledBy="trunkState-heading"
          heading={
            <h2 id="trunkState-heading" tabIndex={-1}>
              {t("trunkState")}
            </h2>
          }
          badgeKey={trunkVerdict.key}
          badgeGlyph={trunkVerdict.glyph}
        >
          {trunk ? (
            <MetadataGrid
              entries={[
                ["branch", <CodeText value={trunk.branch} />],
                ["commit", <CodeText value={trunk.commit} />],
                [
                  "checks",
                  t("checkTotals", {
                    passed: trunk.passed,
                    failed: trunk.failed,
                    notEvaluated: trunk.not_evaluated,
                  }),
                ],
                ["updated", <Timestamp timestamp={trunk.age} now={now} showUtc={showUtc} />],
              ]}
            />
          ) : (
            <p class="muted">{t("noTrunkVerdict")}</p>
          )}
        </Notice>

        <Card labelledBy="openIncident-heading">
          <h2 id="openIncident-heading" tabIndex={-1}>
            {t("openIncident")}
          </h2>
          {incident ? (
            <MetadataGrid
              entries={[
                ["incident", <CodeText value={incident.id} />],
                ["failingCheck", <BidiText value={incident.check} />],
                ["culprit", <CodeText value={incident.culprit_landing} />],
                ["batch", <CodeText value={incident.batch} />],
                ["batchRan", batchRanText(incident.batch_ran_check)],
                ["affected", incident.affected_count ?? t("unknown")],
                ["opened", <Timestamp timestamp={incident.age} now={now} showUtc={showUtc} />],
              ]}
            />
          ) : (
            <p class="muted">{t(data.data_status === "ready" ? "noIncident" : "noKnownIncident")}</p>
          )}
        </Card>
      </div>

      <section aria-labelledby="changes-heading">
        <h2 id="changes-heading" tabIndex={-1} class="section-title">
          {t("changes")}
        </h2>
        <div class="sections">
          {BUCKETS.map(([bucketKey, labelKey, glyph, tone]) => {
            const rows = groups.get(bucketKey) ?? [];
            return (
              <Card key={bucketKey} className="bucket" labelledBy={`${bucketKey}-heading`}>
                <h3 id={`${bucketKey}-heading`} class="bucket-header">
                  <StatusBadge messageKey={labelKey} glyph={glyph} tone={tone} />
                  <span class="count">{t("groupCount", { count: rows.length })}</span>
                </h3>
                {rows.length > 0 ? (
                  <ul class="rows" role="list">
                    {rows.map((row, index) => (
                      <li key={`${row.change}-${index}`} class="change">
                        <div>
                          <strong>
                            <BidiText value={row.change} />
                          </strong>
                          <span class="meta">
                            <MessageText messageKey="rowAccount" params={{ account: row.account }} />
                          </span>
                          <span class="meta">
                            <MessageText messageKey="rowRepository" params={{ repository: row.repository }} />
                          </span>
                        </div>
                        <div>
                          <BidiText value={row.reason} />
                        </div>
                        <div class="meta">
                          <Timestamp timestamp={row.age} now={now} showUtc={showUtc} />
                        </div>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p class="muted">{t("noChanges")}</p>
                )}
              </Card>
            );
          })}
        </div>
      </section>
    </>
  );
}
