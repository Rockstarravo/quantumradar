export const defaultSchedule = { scanHours: 24, dailyUTC: "", freshnessHours: 30 };

export function scheduleFields(s: typeof defaultSchedule) {
  const { scanHours, dailyUTC, freshnessHours } = s;
  if (!scanHours) return { freshnessHours };
  return dailyUTC ? { scanHours, dailyUTC, freshnessHours } : { scanHours, freshnessHours };
}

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
    <div className="field">
      <label>
        <span>Scan frequency</span>
        <select value={scanHours} onChange={(e) => select(Number(e.target.value))}>
          {legacy !== undefined && <option value={0}>Keep existing schedule</option>}
          <option value={1}>Every hour</option>
          <option value={6}>Every 6 hours</option>
          <option value={12}>Every 12 hours</option>
          <option value={24}>Every 24 hours</option>
          <option value={168}>Every week</option>
        </select>
      </label>
      {scanHours === 24 && (
        <label>
          <span>Daily time in UTC (optional)</span>
          <input type="time" value={dailyUTC} onChange={(e) => onChange({ ...value, dailyUTC: e.target.value })} />
        </label>
      )}
      <small className="muted">
        {freshnessHours ? `Inventory becomes stale after ${freshnessHours} hours.` : "Freshness checks are disabled."}{" "}
        {scanHours ? "The first scan is due immediately. The collector picks up due scans at its next check-in." : "Legacy timing is unchanged."}
      </small>
    </div>
  );
}
