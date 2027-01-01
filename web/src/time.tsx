import { t } from "./messages";

export const LOCAL_TIME = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

export interface FormattedAgeProps {
  timestamp: number | null | undefined;
  now?: number;
  showUtc?: boolean;
}

export function FormattedAge({
  timestamp,
  now = Date.now(),
  showUtc = false,
}: FormattedAgeProps) {
  if (timestamp == null || !Number.isFinite(timestamp)) {
    return <>{t("timeUnknown")}</>;
  }
  const date = new Date(timestamp);
  if (!Number.isFinite(date.getTime())) {
    return <>{t("timeUnknown")}</>;
  }
  const seconds = Math.max(0, Math.floor((now - timestamp) / 1000));
  let age = t("justNow");
  if (seconds >= 86400) age = t("daysAgo", { count: Math.floor(seconds / 86400) });
  else if (seconds >= 3600) age = t("hoursAgo", { count: Math.floor(seconds / 3600) });
  else if (seconds >= 60) age = t("minutesAgo", { count: Math.floor(seconds / 60) });
  const utc = date.toISOString();
  const detail = t("utcTime", { time: utc });
  const local = t("localAge", { age, time: LOCAL_TIME.format(date) });
  return (
    <time dateTime={utc} title={detail}>
      {local}
      <span class="sr-only">{t("timeDetail", { utc: detail })}</span>
      {showUtc ? (
        <span class="utc" aria-hidden="true">
          {" · "}
          {detail}
        </span>
      ) : null}
    </time>
  );
}
