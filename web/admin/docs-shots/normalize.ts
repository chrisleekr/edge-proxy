// Audit rows carry random user and token IDs, and the issuers' keys URL
// and audit rows carry the test IdP's random port. Their widths size
// columns and fields, so fixed values keep the layout the same every run.
// Shared by the screenshots and the demo recording, so both show the same data.
export function normalize(url: string, text: string): string {
  let body = text.replace(/https:\/\/127\.0\.0\.1:\d+/g, 'https://idp.example.com');
  if (url.includes('/api/audit')) body = body.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, '00000000-0000-4000-8000-000000000000');
  // Audit rows of case claims, case runs and precision rows carry the
  // prompt's hash, which changes with every prompt edit.
  // Other hashes (a run's events, a note's fields) cover tool calls'
  // real-time durations and results, so every hash is fixed.
  body = body.replace(/"([a-z_]*sha256)":"[0-9a-f]{64}"/g, `"$1":"${'5e'.repeat(32)}"`);
  // A tool call's time is measured in real time.
  if (url.includes('/api/autopilot/cases/')) body = body.replace(/"duration_ms":\d+/g, '"duration_ms":4');
  // Postgres stamps a token's creation with the real time, not admin's
  // clock; the fixture creates the edge token 4 days before the shots.
  if (url.includes('/api/tokens')) body = body.replace(/"created_at":"[^"]*"/g, `"created_at":"${new Date(Date.parse(process.env.SHOT_TIME!) - 4 * 86_400_000).toISOString()}"`);
  return body;
}
