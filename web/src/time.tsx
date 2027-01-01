import { t } from "./messages";

export const LOCAL_TIME = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "short",
  day: "numeric",
  hour: "numeric",
  minute: "2-digit",
  timeZoneName: "short",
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
  const deltaMs = now - timestamp;
  let age = t("justNow");
  if (deltaMs < 0) {
    const seconds = Math.max(1, Math.floor((timestamp - now) / 1000));
    if (seconds >= 86400) age = t("inDays", { count: Math.floor(seconds / 86400) });
    else if (seconds >= 3600) age = t("inHours", { count: Math.floor(seconds / 3600) });
    else if (seconds >= 60) age = t("inMinutes", { count: Math.floor(seconds / 60) });
    else age = t("inSeconds", { count: seconds });
  } else {
    const seconds = Math.floor(deltaMs / 1000);
    if (seconds >= 86400) age = t("daysAgo", { count: Math.floor(seconds / 86400) });
    else if (seconds >= 3600) age = t("hoursAgo", { count: Math.floor(seconds / 3600) });
    else if (seconds >= 60) age = t("minutesAgo", { count: Math.floor(seconds / 60) });
  }
  const utc = date.toISOString();
  const year = date.getUTCFullYear();
  const dateTime = year >= 1 && year <= 9999 ? utc : undefined;
  const detail = t("utcTime", { time: utc });
  const local = t("localAge", { age, time: LOCAL_TIME.format(date) });
  return (
    <time dateTime={dateTime} title={detail}>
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
