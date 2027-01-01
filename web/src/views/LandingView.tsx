import { BdiText, CodeText } from "../bidi";
import { type MessageKey, renderMessage, t } from "../messages";
import {
  batchRanLabel,
  FieldList,
  SectionHeading,
  StatusLabel,
  verdictInfo,
} from "../status";
import { FormattedAge } from "../time";
import type { ChangeBucket, ChangeRow, LandingViewData, Tone } from "../types";

const BUCKETS: ReadonlyArray<
  readonly [bucket: ChangeBucket, labelKey: MessageKey, glyph: string, tone: Tone]
> = [
  ["decide", "decide", "!", "caution"],
  ["repair", "repair", "×", "negative"],
  ["wait", "wait", "…", "neutral"],
  ["unknown", "unknownBucket", "?", "neutral"],
];

export interface LandingViewProps {
  data: LandingViewData | null | undefined;
  now?: number;
  showUtc?: boolean;
}

export function LandingView({
  data,
  now = Date.now(),
  showUtc = false,
}: LandingViewProps) {
  if (!data || data.data_status === "empty") return null;

  const trunk = data.trunk ?? null;
  const incident = data.open_incident ?? null;
  const groups = new Map<ChangeBucket, readonly ChangeRow[]>(
    (data.groups ?? []).map(group => [group.bucket, group.changes]),
  );
  const [trunkLabelKey, trunkGlyph, trunkTone] = verdictInfo(trunk?.verdict);

  return (
    <>
      <div class="overview">
        <section
          class={`notice state-${trunkTone}`}
          aria-labelledby="trunkState-heading"
        >
          <SectionHeading idKey="trunkState" />
          <StatusLabel
            labelKey={trunkLabelKey}
            glyph={trunkGlyph}
            tone={trunkTone}
          />
          {trunk ? (
            <FieldList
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
                [
                  "updated",
                  <FormattedAge
                    timestamp={trunk.age}
                    now={now}
                    showUtc={showUtc}
                  />,
                ],
              ]}
            />
          ) : (
            <p class="muted">{t("noTrunkVerdict")}</p>
          )}
        </section>

        <section class="card" aria-labelledby="openIncident-heading">
          <SectionHeading idKey="openIncident" />
          {incident ? (
            <FieldList
              entries={[
                ["incident", <CodeText value={incident.id} />],
                ["failingCheck", <BdiText value={incident.check} />],
                ["culprit", <CodeText value={incident.culprit_landing} />],
                ["batch", <CodeText value={incident.batch} />],
                ["batchRan", batchRanLabel(incident.batch_ran_check)],
                ["affected", String(incident.affected_count ?? t("unknown"))],
                [
                  "opened",
                  <FormattedAge
                    timestamp={incident.age}
                    now={now}
                    showUtc={showUtc}
                  />,
                ],
              ]}
            />
          ) : (
            <p class="muted">
              {t(data.data_status === "ready" ? "noIncident" : "noKnownIncident")}
            </p>
          )}
        </section>
      </div>

      <section aria-labelledby="changes-heading">
        <SectionHeading idKey="changes" className="section-title" />
        <div class="sections">
          {BUCKETS.map(([bucket, labelKey, glyph, tone]) => {
            const rows = groups.get(bucket) ?? [];
            return (
              <section
                key={bucket}
                class="card bucket"
                aria-labelledby={`${bucket}-heading`}
              >
                <h3 id={`${bucket}-heading`}>
                  <StatusLabel labelKey={labelKey} glyph={glyph} tone={tone} />
                  <span class="count">
                    {t("groupCount", { count: rows.length })}
                  </span>
                </h3>
                {rows.length > 0 ? (
                  <ul class="rows" role="list">
                    {rows.map((row, index) => (
                      <li key={index} class="change">
                        <div>
                          <strong>
                            <BdiText value={row.change} />
                          </strong>
                          <span class="meta">
                            {renderMessage("rowAccount", {
                              account: <BdiText value={row.account} />,
                            })}
                          </span>
                          <span class="meta">
                            {renderMessage("rowRepository", {
                              repository: <BdiText value={row.repository} />,
                            })}
                          </span>
                        </div>
                        <div>
                          <BdiText value={row.reason} />
                        </div>
                        <div class="meta">
                          <FormattedAge
                            timestamp={row.age}
                            now={now}
                            showUtc={showUtc}
                          />
                        </div>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p class="muted">{t("noChanges")}</p>
                )}
              </section>
            );
          })}
        </div>
      </section>
    </>
  );
}
