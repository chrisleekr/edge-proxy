import { useQuery } from '@tanstack/react-query';

// Types mirror the admin API (internal/admin). Configs are passed through
// as JSON; the server validates every save.

export type Phase = 'config' | 'rate_limit' | 'request_headers';

export interface FieldDef {
  name: string;
  label: string;
  type: string;
  keyed: boolean;
  phases: Phase[];
  available: boolean;
  // Exact fields hold names compared whole: only eq, ne, in and not_in apply.
  exact: boolean;
  // Deprecated fields stay readable in existing rules but are not offered for new ones.
  deprecated?: boolean;
  // What a value list for this field holds, such as "User agents"; absent when no value list can.
  list_kind?: string;
  // Operators that take a value list, and whether it is limited to is in and is not in.
  list_ops?: string[];
  list_exact?: boolean;
}

export interface OpDef {
  name: string;
  label: string;
  list: boolean;
  no_value: boolean;
  negates?: string;
  types: string[];
}

// RuleChoices are the values a rule's settings take, as the server accepts them.
export interface RuleChoices {
  algorithms: string[];
  key_kinds: { name: string; named: boolean }[];
  max_key_parts: number;
  on_missing_keys: string[];
  actions: string[];
  fail_modes: string[];
  auth_modes: string[];
  forward_modes: string[];
  header_ops: string[];
  response_kinds: { name: string; status: number }[];
  content_types: string[];
  // Each kind's default bodies, problem+json first, which new bodies start from.
  response_bodies: Record<string, { content_type: string; body: string }[]>;
  jwt_algorithms: string[];
  methods: string[];
  block_modes: string[];
  distinct_of_kinds: string[];
  signals: { name: string; needs?: string[]; needs_headers?: string[] }[];
}

export interface Schema {
  fields: FieldDef[];
  operators: OpDef[];
  rules: RuleChoices;
  // Headers the CDN sets, in lower case, that rules may read.
  cdn_headers: string[];
  cdn_source_headers: string[];
  // The cdn_headers trusted until global.cdn_trusted_headers is set.
  cdn_trusted_default: string[];
}

export interface Checked {
  errors: Issue[];
  warnings: Issue[];
}

export interface Issue {
  path: string;
  message: string;
}

export interface Rendered {
  text: string;
  length: number;
  errors: Issue[];
  warnings: Issue[];
}

export interface Me {
  username: string;
  permissions: string[];
  // The deployment's LOG_SEARCH_URL template; absent when it is not set.
  log_search_url?: string;
  identities?: { provider: string; email: string }[];
}

export interface Providers {
  password: boolean;
  providers: { id: string; name: string }[];
}

// Json is a value the server defines and validates; the UI passes it
// through and narrows it only where it reads a field.
export type Json = unknown;

export type JsonObject = Record<string, Json>;

// Rule names the fields the rule list summarizes; the rest pass through.
export interface Rule {
  id: string;
  expression: Json;
  action?: string;
  limit?: number;
  period?: string;
  key?: string[];
  ops?: Json[];
  settings?: JsonObject;
  hosts?: string[];
  replaces?: string[];
  [k: string]: Json;
}

export interface Config {
  schema: number;
  version: number;
  kill_switch: { rate_limit: boolean; auth: boolean; block?: boolean };
  global: JsonObject & { defaults: JsonObject };
  auth: { issuers: Json[] | null; default_accepted: string[] | null };
  config_rules: Rule[] | null;
  rate_limit_rules: Rule[] | null;
  request_header_rules: Rule[] | null;
}

export interface TestResult {
  name: string;
  pass: boolean;
  failures?: string[];
}

export interface Draft {
  config: Config;
  tests: Json[] | null;
  base_version: number | null;
  revision: number;
  updated_by: string;
  updated_at: string;
  // overlay is the active version's autopilot rules, which the draft does
  // not hold; adopted lists those adopted since the last publish.
  overlay: Rule[];
  adopted: string[];
  // notes are the reasons given for rule changes since the last publish.
  notes: Note[];
}

// Note is why a person changed a rule.
export interface Note {
  rule: string;
  text: string;
  by: string;
  at: string;
}

export interface Saved {
  revision: number;
  warnings: Issue[];
  test_results: TestResult[] | null;
}

export interface Version {
  version: number;
  author: string;
  published_at: string;
  message: string;
  source: string;
  based_on: number | null;
  status: string;
  change_summary: string;
  override_reason: string | null;
  guard_outcome: { at: string; decision: string; baseline_version?: number | undefined; signals?: Record<string, Json> } | null;
  guard_override_reason?: string | null;
  abort_reason: string | null;
}

// The guard fields the UI reads to explain a canary's gate and whether it can roll back.
export interface GuardGate {
  step_min_time: string;
  min_requests: number;
  enabled: boolean;
  max_auto_rollbacks_per_publish: number;
  signals: Record<string, { mode: string }>;
}

export interface VersionDetail extends Version {
  config: Config;
  guard_override?: GuardGate | null;
  tests: Json[] | null;
  test_results: TestResult[] | null;
}

export interface FieldChange {
  path: string;
  before: Json;
  after: Json;
}

export interface Diff {
  sections: FieldChange[] | null;
  phases: Record<string, { added: string[] | null; removed: string[] | null; changed: { id: string; fields: FieldChange[] }[] | null; reordered: boolean }>;
}

// Problem is an RFC 9457 error from the API.
export class Problem extends Error {
  constructor(
    public status: number,
    public title: string,
    public detail?: string,
    public errors: Issue[] = [],
    public testResults: TestResult[] = [],
  ) {
    super(detail || title);
  }
}

export async function api<T = unknown>(method: string, path: string, body?: unknown, headers: Record<string, string> = {}, signal: AbortSignal | null = null): Promise<T> {
  const res = await fetch(path, {
    method,
    signal,
    headers: body === undefined ? headers : { 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? null : JSON.stringify(body),
  });
  if (res.status === 204) return undefined as T;
  const data = (await res.json().catch(() => ({}))) as Partial<{ title: string; detail: string; errors: Issue[]; test_results: TestResult[] }>;
  // A body cut off by the signal is a failure, not an empty answer.
  signal?.throwIfAborted();
  if (!res.ok) throw new Problem(res.status, data.title || res.statusText || `HTTP ${res.status}`, data.detail, data.errors ?? [], data.test_results ?? []);
  return data as T;
}

export const etag = (revision: number) => `"${revision}"`;

// meQuery is the signed-in user; App watches it to show sign in.
// Public: the sign-in page reads it before there is a session.
// It gives up after a few seconds, and fails rather than pauses offline,
// since the password form waits for it.
export const providersQuery = { queryKey: ['providers'], queryFn: () => api<Providers>('GET', '/api/auth/providers', undefined, {}, AbortSignal.timeout(5000)), retry: false, networkMode: 'always' as const };
export const meQuery = { queryKey: ['me'], queryFn: () => api<Me>('GET', '/api/auth/me'), retry: false };

// useCan says whether the signed-in role holds a permission, from the
// cached user, so any screen can check one without props.
export function useCan() {
  const me = useQuery(meQuery);
  return (p: string) => !!me.data?.permissions.includes(p);
}
