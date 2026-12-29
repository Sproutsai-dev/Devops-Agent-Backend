/** Clock time in Indian Standard Time, independent of the browser zone. */
export function formatIst(value: string | number | Date) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  // 12-hour clock with AM/PM. en-GB with hour12 off was printing 23:51:57.
  const clock = new Intl.DateTimeFormat("en-US", {
    timeZone: "Asia/Kolkata",
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  }).format(date);
  return `${clock} IST`;
}
