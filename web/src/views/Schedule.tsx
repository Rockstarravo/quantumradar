import { freshnessText, scheduleText, scheduleWords as text } from "../labels";
import { Field, SelectField, Stack } from "../ui";

export const defaultSchedule = { scanHours: 24, dailyUTC: "", freshnessHours: 30 };

export function scheduleFields(s: typeof defaultSchedule) {
  const { scanHours, dailyUTC, freshnessHours } = s;
  if (!scanHours) return { freshnessHours };
  return dailyUTC ? { scanHours, dailyUTC, freshnessHours } : { scanHours, freshnessHours };
}

const frequencies = [1, 6, 12, 24, 168];

// Schedule picks how often a scope is scanned. A scope from before scan
// times could be set (legacy is its freshness time) may keep its own.
export function Schedule({
  value,
  onChange,
  legacy,
}: {
  value: typeof defaultSchedule;
  onChange: (s: typeof defaultSchedule) => void;
  legacy?: number | undefined;
}) {
  const { scanHours, dailyUTC, freshnessHours } = value;
  const select = (hours: number) => {
    const stale = hours ? Math.ceil(hours * 1.25) : (legacy ?? 0);
    onChange({ scanHours: hours, dailyUTC: "", freshnessHours: stale });
  };
  return (
    <Stack>
      <SelectField
        label={text.frequency}
        value={String(scanHours)}
        options={[
          ...(legacy === undefined ? [] : [{ value: "0", label: text.keep }]),
          ...frequencies.map((h) => ({ value: String(h), label: scheduleText({ scanHours: h, freshnessHours: 0 }) })),
        ]}
        onChange={(v) => select(Number(v))}
        hint={`${freshnessText(freshnessHours)} ${scanHours ? text.first : text.unchanged(scheduleText({ freshnessHours }))}`}
      />
      {scanHours === 24 && (
        <Field label={text.daily} type="time" value={dailyUTC} onChange={(v) => onChange({ scanHours, freshnessHours, dailyUTC: v })} />
      )}
    </Stack>
  );
}
