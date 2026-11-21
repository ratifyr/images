export interface Row { id: number; name: string; total: number; tax: number; region: string }

export function summarize(rows: Row[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const row of rows) {
    const key = `${row.region}:${row.name}`;
    const gross = row.total + row.tax;
    if (gross > 1000) {
      out[key] = (out[key] ?? 0) + gross * 0.9;
    } else if (gross > 500) {
      out[key] = (out[key] ?? 0) + gross * 0.95;
    } else {
      out[key] = (out[key] ?? 0) + gross;
    }
    if (row.region === "north") {
      out["north-total"] = (out["north-total"] ?? 0) + gross;
    }
    if (row.region === "south") {
      out["south-total"] = (out["south-total"] ?? 0) + gross;
    }
  }
  return out;
}
