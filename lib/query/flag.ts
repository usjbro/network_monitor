// KAN-447 stage 3: the query route is off unless QUERY_SERVICE is exactly "1"
// (Standing Rule 6).
export function queryServiceEnabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  return env.QUERY_SERVICE === '1';
}
