import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { type FormEvent, type ReactNode, useContext, useState } from 'react';
import { api, type Config, type Issue, type Json, type JsonObject, type Schema } from '../api';
import { useDraft } from '../draft';
import { Link, navigate, useLeaveGuard } from '../router';
import { phases, ruleLink, rulesOf } from '../phases';
import { GuardForm, guardWhere } from '../GuardForm';
import { Amount, Choice, Count, Errors, kindWhen, Labeled, Lines, setField, sizeUnits, spanUnits, timeUnits, without } from '../RuleForms';
import { Badge, Button, CanWrite, Card, Check, ConfirmButton, Editable, ErrorBox, type Field, Hint, Input, JsonEditor, Jump, Notice, Page, Pending, ReadOnlyNote, Reference } from '../ui';

// The section forms edit the draft directly. The draft's own check, run by
// the server on every edit, puts each problem under its field and keeps
// Save off until there are none; nothing here validates.

export const useSchema = () => useQuery({ queryKey: ['schema'], queryFn: () => api<Schema>('GET', '/api/expr/schema'), staleTime: Infinity });

// q quotes a name as the server's issue paths do, such as responses["web"].
export const q = (name: string) => JSON.stringify(name);

// only keeps the issues for exactly this path, not those inside it.
const only = (issues: Issue[], path: string) => issues.filter((i) => i.path === path);

// Section is a form with JSON as a fallback. The form cannot show text
// that does not parse, so the JSON must be valid to go back to it.
function Section<T>({
  title,
  label,
  get,
  set,
  intro,
  info,
  id,
  children,
}: {
  id?: string | undefined;
  title: string;
  label: string;
  get: (c: Config) => T;
  set: (c: Config, v: T) => Config;
  intro: ReactNode;
  info?: ReactNode;
  children: ReactNode;
}) {
  const d = useDraft();
  const canWrite = useContext(CanWrite);
  const [asJSON, setAsJSON] = useState(false);
  return (
    <Card id={id} title={title} intro={intro} info={info}>
      {asJSON ? (
        <JsonEditor key={d.discards} label={label} value={get(d.config)} onChange={(v) => d.setConfig((c) => set(c, v))} onValidity={(ok) => d.markInvalid(label, !ok)} />
      ) : (
        <Editable>
          <div className="flex flex-col gap-4">{children}</div>
        </Editable>
      )}
      {canWrite && (
        <div className="mt-4">
          <Button disabled={d.invalid.includes(label)} onClick={() => setAsJSON(!asJSON)}>
            {asJSON ? 'Use the form' : `Edit ${title} as JSON`}
          </Button>
        </div>
      )}
    </Card>
  );
}

function Text({ label, hint, issues, value, onChange, placeholder }: { label: string; hint?: ReactNode; issues: Issue[]; value: Json; onChange: (v: string) => void; placeholder?: string }) {
  return (
    <Labeled label={label} hint={hint} issues={issues}>
      <input className="max-w-md" placeholder={placeholder} value={typeof value === 'string' ? value : ''} onChange={(e) => onChange(e.target.value)} />
    </Labeled>
  );
}

// contentLabel names a content type in a word for an entry's summary.
export const contentLabel = (t: Json) =>
  typeof t !== 'string' ? undefined : t.startsWith('application/problem+json') ? 'JSON problem' : t.startsWith('application/json') ? 'JSON' : t.startsWith('text/html') ? 'HTML' : t.startsWith('text/plain') ? 'text' : t;

// AddNamed adds an entry to a map keyed by name. A name already in the map
// would replace that entry, so it is refused here rather than lost.
function AddNamed({ label, button, example, taken, onAdd }: { label: string; button: string; example: string; taken: string[]; onAdd: (name: string) => void }) {
  const [name, setName] = useState('');
  const exists = taken.includes(name);
  return (
    <div className="flex flex-col gap-2 border-t border-line pt-4">
      <Input label={label} hint={`Lowercase letters, digits, - and _, such as ${example}. It cannot be changed later.`} className="max-w-sm" value={name} onChange={(e) => setName(e.target.value)} />
      <Hint>{exists && `“${name}” already exists. Pick another name.`}</Hint>
      <div>
        <Button disabled={!name || exists} onClick={() => (onAdd(name), setName(''))}>
          {button}
        </Button>
      </div>
    </div>
  );
}

// Entry frames one named entry with its name's problems and a remove button.
// It starts closed, showing one summary line, so a long list stays easy to
// scan.
function Entry({
  title,
  summary,
  usedBy,
  problems,
  issues,
  remove,
  onRemove,
  children,
}: {
  title: string;
  summary: ReactNode;
  usedBy: string[];
  problems: boolean;
  issues: Issue[];
  remove: string;
  onRemove: () => void;
  children: ReactNode;
}) {
  // Opens on a problem and then stays open, so fixing the last problem
  // never folds the form away mid-edit; the person closes it.
  const [open, setOpen] = useState(problems);
  if (problems && !open) setOpen(true);
  return (
    <details open={open} onToggle={(e) => setOpen(e.currentTarget.open)} className="group rounded-control border border-line">
      <summary className="flex cursor-pointer list-none flex-wrap [&::-webkit-details-marker]:hidden items-baseline gap-x-3 gap-y-0.5 rounded-control px-4 py-3 hover:bg-soft">
        <span aria-hidden className="text-muted transition-transform group-open:rotate-90">
          ▸
        </span>
        <span className="font-mono text-sm font-medium text-heading">{title}</span>
        <span className="text-sm text-body">{summary}</span>
        <span className={`text-sm ${usedBy.length ? 'text-body' : 'text-warning'}`}>{usedBy.length ? `used by ${usedBy.join(', ')}` : 'not used'}</span>
        {problems && <span className="text-sm text-danger">has problems</span>}
      </summary>
      <div className="flex flex-col gap-4 border-t border-line p-4">
        <Errors issues={issues} />
        {children}
        <div>
          <ConfirmButton variant="danger" title={`${remove}?`} action={remove} confirm="It leaves the draft. Anything that uses it shows a problem until changed." onConfirm={onRemove}>
            {remove}
          </ConfirmButton>
        </div>
      </div>
    </details>
  );
}

// configRules lists the access rules with their settings, for "used by".
const configRules = (c: Config) => (c.config_rules ?? []).map((r) => ({ id: r.id, settings: r.settings ?? {} }));

export type Body = { content_type: string; body: string };
export type Template = { status?: number | undefined; content_type?: string; body?: string; variants?: Body[] };
type Templates = Record<string, Template>;

// bodiesOf lists a template's bodies, its default first, as the edge orders them.
// The JSON editor can store any value as variants; only an array of objects is read, and validation reports the rest.
export const bodiesOf = (t: Template): Body[] => [
  { content_type: t.content_type ?? '', body: t.body ?? '' },
  ...(Array.isArray(t.variants) ? t.variants.filter((v): v is Body => typeof v === 'object' && v !== null) : []),
];

// withBodies stores bodies back: the first is the default, the rest are variants.
export const withBodies = (t: Template, [first, ...rest]: Body[]): Template => {
  const { variants: _, ...base } = t;
  return { ...base, content_type: first!.content_type, body: first!.body, ...(rest.length ? { variants: rest } : {}) };
};

// templateKind is the kind whose default bodies fit a template: one that uses
// it as its default, else the first kind with its status.
export const templateKind = (c: Config, name: string, status: unknown, kinds: { name: string; status: number }[]) => {
  const defaults = (c.global.defaults.responses ?? {}) as Record<string, string>;
  return kinds.find((k) => defaults[k.name] === name)?.name ?? kinds.find((k) => k.status === status)?.name;
};

// templateUsers names what sends a template: kinds that default to it, and rules.
export const templateUsers = (c: Config, name: string, kinds: { name: string }[]) => {
  const defaults = (c.global.defaults.responses ?? {}) as Record<string, string>;
  return [
    ...kinds.filter((k) => defaults[k.name] === name).map((k) => `the default for ${k.name.replaceAll('_', ' ')}`),
    ...configRules(c)
      .filter((r) => Object.values((r.settings.responses ?? {}) as Record<string, Json>).includes(name))
      .map((r) => `rule ${r.id}`),
  ];
};

// The bulk action adds only the page types, so a template's default body and
// any JSON body it has stay as they are.
const pageTypes = ['text/html; charset=utf-8', 'text/plain; charset=utf-8'];

export function Templates() {
  const d = useDraft();
  const canWrite = useContext(CanWrite);
  const schema = useSchema();
  if (!schema.data) return <Pending error={schema.error} />;
  const { response_kinds: kinds, response_bodies } = schema.data.rules;
  const all = (d.config.global.responses ?? {}) as Templates;
  const names = Object.keys(all).sort();
  const setAll = (t: Templates) => d.setConfig((c) => ({ ...c, global: { ...c.global, responses: t } }));
  const defaults = (d.config.global.defaults.responses ?? {}) as Record<string, string>;
  const withPages = (n: string, t: Template) => {
    const have = bodiesOf(t);
    const k = templateKind(d.config, n, t.status, kinds);
    const more = (response_bodies[k ?? ''] ?? []).filter((b) => pageTypes.includes(b.content_type) && !have.some((h) => h.content_type === b.content_type));
    return more.length ? withBodies(t, [...have, ...more]) : t;
  };
  const pages = names.filter((n) => withPages(n, all[n]!) !== all[n]).length;
  const addPages = () => setAll(Object.fromEntries(names.map((n) => [n, withPages(n, all[n]!)])));
  return (
    <Page title="Templates">
      <ReadOnlyNote />
      <Section
        title="Response templates"
        label="Response templates"
        get={(c) => c.global.responses}
        set={(c, v) => ({ ...c, global: { ...c.global, responses: v } })}
        intro="Responses the edge sends itself, such as the 429 for a rate limit. Name one for each kind below, or in an access rule's response templates."
        info="The edge answers some requests without asking the upstream: bad requests, missing tokens, rate limits, timeouts. A template sets the status and the bodies of that answer, one per content type, and the edge sends the one the request's Accept prefers. Every one is sent with Cache-Control: no-store."
      >
        {names.length === 0 && <p className="text-body">No templates yet.</p>}
        {names.map((name) => {
          const t = all[name]!;
          const users = templateUsers(d.config, name, kinds);
          return (
            <Link key={name} to={`/templates/${encodeURIComponent(name)}`} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 rounded-control border border-line px-4 py-3 hover:bg-soft">
              <span className="font-mono text-sm font-medium text-heading">{name}</span>
              <span className="text-sm text-body">{[t.status, ...bodiesOf(t).map((b) => contentLabel(b.content_type))].filter(Boolean).join(', ')}</span>
              <span className={`text-sm ${users.length ? 'text-body' : 'text-warning'}`}>{users.length ? `used by ${users.join(', ')}` : 'not used'}</span>
              {d.at(`global.responses[${q(name)}]`).length > 0 && <span className="text-sm text-danger">has problems</span>}
            </Link>
          );
        })}
        {canWrite && pages > 0 && (
          <div>
            <Button onClick={addPages}>Add default HTML and text pages</Button>
            <Hint>
              Adds them to {pages} template{pages === 1 ? '' : 's'}. Browsers then get a page, and API clients keep the default body.
            </Hint>
          </div>
        )}
        <AddNamed label="New template name" button="Add template" example="slow-down" taken={names} onAdd={(n) => (setAll({ ...all, [n]: { body: '' } }), navigate(`/templates/${encodeURIComponent(n)}`))} />
      </Section>
      <Section
        title="Default response per kind"
        label="Default responses"
        get={(c) => c.global.defaults.responses}
        set={(c, v) => ({ ...c, global: { ...c.global, defaults: { ...c.global.defaults, responses: v } } })}
        intro="Which template each kind of edge response uses unless an access rule picks another. Every kind needs one, and only templates with the kind's status are offered, so add a template with that status first."
      >
        <div className="grid gap-3 text-sm sm:grid-cols-[minmax(0,28rem)_minmax(0,1fr)] sm:items-center">
          {kinds.map(({ name: k, status }) => (
            <label key={k} className="contents">
              <span className="flex flex-col">
                <span className="font-medium text-heading">
                  {k.replaceAll('_', ' ')} ({status})
                </span>
                <span className="text-body">{kindWhen[k]}</span>
              </span>
              <span className="flex flex-col gap-1">
              <Choice
                value={defaults[k]}
                options={names.filter((n) => all[n]!.status === status)}
                labels={{}}
                onChange={(v) => d.setConfig((c) => ({ ...c, global: { ...c.global, defaults: { ...c.global.defaults, responses: setField(defaults, k, v) } } }))}
              />
              {!names.some((n) => all[n]!.status === status) && <span className="text-body">No {status} template yet. Add one above.</span>}
              </span>
            </label>
          ))}
        </div>
        <Errors issues={d.at('global.defaults.responses')} />
      </Section>
    </Page>
  );
}

type Policies = Record<string, JsonObject>;

export function CORS() {
  const d = useDraft();
  const schema = useSchema();
  if (!schema.data) return <Pending error={schema.error} />;
  const all = (d.config.global.cors_policies ?? {}) as Policies;
  const names = Object.keys(all).sort();
  const setAll = (p: Policies) => d.setConfig((c) => ({ ...c, global: { ...c.global, cors_policies: p } }));
  return (
    <Page
      title="CORS policies"
      info="CORS tells a browser which other sites may call this API from their pages. An access rule picks a policy for its routes; a policy no rule picks has no effect. The edge answers preflight requests itself."
    >
      <ReadOnlyNote />
      <Section
        title="Policies"
        label="CORS policies"
        get={(c) => c.global.cors_policies}
        set={(c, v) => ({ ...c, global: { ...c.global, cors_policies: v } })}
        intro="Which other sites may call the API from a browser. A policy does nothing until an access rule picks it under CORS policy."
      >
        {names.length === 0 && <p className="text-body">No policies yet.</p>}
        {names.map((name) => {
          const p = `global.cors_policies[${q(name)}]`;
          const cp = all[name]!;
          const set = (k: string, v: Json) => setAll({ ...all, [name]: setField(cp, k, v) });
          const methods = (cp.methods ?? []) as string[];
          return (
            <Entry
              key={name}
              title={name}
              summary={((cp.origins ?? []) as string[]).map((o) => (o === '*' ? 'any site' : o)).join(', ') || 'no sites'}
              usedBy={configRules(d.config)
                .filter((r) => r.settings.cors_policy === name)
                .map((r) => `rule ${r.id}`)}
              problems={d.at(p).length > 0}
              issues={only(d.at(p), p)}
              remove={`Remove policy ${name}`}
              onRemove={() => setAll(Object.fromEntries(Object.entries(all).filter(([n]) => n !== name)))}
            >
              <Lines
                label="Allowed sites"
                item="Allowed site"
                noun="site"
                values={cp.origins}
                onChange={(v) => set('origins', v)}
                at={d.at}
                path={`${p}.origins`}
                placeholder="such as https://app.example.com"
                hint="Scheme and host as the browser sends them in Origin: lowercase, no path, no default port (:443, :80) and an international name in its xn-- form, such as https://app.example.com or http://localhost:3000. * allows any site, but not with cookies."
              />
              <fieldset className="flex flex-col gap-1 text-sm">
                <legend className="font-medium text-heading">Methods</legend>
                <span className="text-body">Methods the browser may use beyond GET, HEAD and simple POST, such as PUT and DELETE.</span>
                <div className="flex flex-wrap gap-x-4 gap-y-1">
                  {[...new Set([...schema.data.rules.methods, ...methods])].map((m) => (
                    <Check key={m} label={m} checked={methods.includes(m)} onChange={(e) => set('methods', e.target.checked ? [...methods, m] : methods.filter((x) => x !== m))} />
                  ))}
                </div>
                <Errors issues={d.at(`${p}.methods`)} />
              </fieldset>
              <Lines
                label="Headers the page may send"
                item="Request header"
                noun="request header"
                values={cp.request_headers}
                onChange={(v) => set('request_headers', v)}
                at={d.at}
                path={`${p}.request_headers`}
                placeholder="such as content-type"
                hint="Such as content-type and authorization. * allows any, but not with cookies."
              />
              <Lines
                label="Headers the page may read"
                item="Exposed header"
                noun="exposed header"
                values={cp.exposed_headers}
                onChange={(v) => set('exposed_headers', v)}
                at={d.at}
                path={`${p}.exposed_headers`}
                placeholder="such as x-request-id"
                hint="Response headers page scripts may read, such as x-request-id."
              />
              <div className="flex flex-col gap-1">
                <Check label="Let browsers send cookies and Authorization" checked={cp.credentials === true} onChange={(e) => set('credentials', e.target.checked || undefined)} />
                <Errors issues={d.at(`${p}.credentials`)} />
              </div>
              <Labeled label="Browsers may reuse the answer for" hint="Optional, up to 24 hours, such as 10 minutes. Leave empty to let each browser decide." issues={d.at(`${p}.max_age`)}>
                <Amount value={cp.max_age === '0s' ? undefined : cp.max_age} units={timeUnits.slice(0, 3)} fallback="m" duration onChange={(v) => set('max_age', v)} />
              </Labeled>
            </Entry>
          );
        })}
        <AddNamed label="New policy name" button="Add policy" example="web" taken={names} onAdd={(n) => setAll({ ...all, [n]: { origins: [''] } })} />
      </Section>
    </Page>
  );
}

export type ValueListDef = { field: string; values: string[] };

// namedLists collects the value lists an expression uses.
const namedLists = (n: Json, out: Set<string>) => {
  const x = n as { rules?: Json[]; value?: { list?: string } } | null;
  if (x?.rules) x.rules.forEach((r) => namedLists(r, out));
  else if (typeof x?.value?.list === 'string') out.add(x.value.list);
};

// renameListRefs points every condition that uses the list from at to, so a
// rename and its references land in the same draft edit.
const renameListRefs = (n: Json, from: string, to: string): Json => {
  const x = n as { rules?: Json[]; value?: { list?: string } } | null;
  if (x?.rules) return { ...x, rules: x.rules.map((r) => renameListRefs(r, from, to)) };
  return x?.value?.list === from ? { ...x, value: { ...x.value, list: to } } : n;
};

// listUsers lists the IDs of the rules that use a value list, in any phase.
export const listUsers = (c: Config, name: string) =>
  phases
    .flatMap((p) => rulesOf(c, p.key))
    .filter((r) => {
      const s = new Set<string>();
      namedLists(r.expression, s);
      return s.has(name);
    })
    .map((r) => r.id);

// withList puts a value list under its name in the config, removing the old key
// and rewriting the rules that use it when the name changed.
export function withList(c: Config, old: string | undefined, name: string, def: ValueListDef): Config {
  const lists = (c.global.lists ?? {}) as Record<string, ValueListDef>;
  // Same name: overwrite in place so key order and the draft's no-edit comparison hold.
  if (!old || old === name) return { ...c, global: { ...c.global, lists: { ...lists, [name]: def } } };
  const { [old]: _, ...rest } = lists;
  const next: Config = { ...c, global: { ...c.global, lists: { ...rest, [name]: def } } };
  for (const { key } of phases) next[key] = rulesOf(c, key).map((r) => ({ ...r, expression: renameListRefs(r.expression, old, name) }));
  return next;
}

export function ValueLists() {
  const d = useDraft();
  const canWrite = useContext(CanWrite);
  const schema = useSchema();
  if (!schema.data) return <Pending error={schema.error} />;
  const all = (d.config.global.lists ?? {}) as Record<string, ValueListDef>;
  const names = Object.keys(all).sort();
  return (
    <Page title="Value lists" info="A value list holds one kind of value. A rule can use it only on a field of that kind, and the values are checked as that field's values. Addresses are not value lists: they go in IP lists.">
      <ReadOnlyNote />
      <p className="text-body">
        A value list is a named set of values, such as user agents or countries, that many rules use as <code>$name</code>. It is part of the policy: changes take effect when you publish. IP addresses? Use{' '}
        <Link to="/ip-lists" className="font-medium text-heading underline">
          IP lists
        </Link>
        .
      </p>
      {canWrite && (
        <div>
          <Button variant="primary" onClick={() => navigate('/value-lists/_new')}>
            New value list
          </Button>
        </div>
      )}
      {names.length === 0 && <p className="text-body">No value lists yet.</p>}
      <ul className="flex flex-col gap-2">
        {names.map((name) => {
          const g = all[name]!;
          const def = schema.data.fields.find((f) => f.name === g.field);
          const used = listUsers(d.config, name);
          const n = (g.values ?? []).length;
          return (
            <li key={name} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 rounded-control border border-line px-4 py-3 text-sm">
              <Link to={`/value-lists/${encodeURIComponent(name)}`} className="break-all font-mono font-medium text-heading underline">
                {name}
              </Link>
              <span className="text-body">
                {def?.list_kind ?? g.field} · {n.toLocaleString()} {n === 1 ? 'value' : 'values'}
              </span>
              {used.length ? (
                <span className="text-body">
                  used by{' '}
                  {used.map((id, i) => (
                    <span key={id}>
                      {i > 0 && ', '}
                      <Link to={ruleLink(d.config, id) ?? '/rules'} className="font-medium text-heading underline">
                        {id}
                      </Link>
                    </span>
                  ))}
                </span>
              ) : (
                <span className="text-warning">not used</span>
              )}
              {d.at(`global.lists[${q(name)}]`).length > 0 && <span className="text-danger">has problems</span>}
            </li>
          );
        })}
      </ul>
    </Page>
  );
}

export function Issuers() {
  const d = useDraft();
  const schema = useSchema();
  if (!schema.data) return <Pending error={schema.error} />;
  const issuers = (d.config.auth.issuers ?? []) as JsonObject[];
  const accepted = d.config.auth.default_accepted ?? [];
  const ids = issuers.map((i) => i.id).filter((id): id is string => typeof id === 'string' && id !== '');
  const setAuth = (a: Partial<Config['auth']>) => d.setConfig((c) => ({ ...c, auth: { ...c.auth, ...a } }));
  const setIssuer = (i: number, k: string, v: Json) => setAuth({ issuers: issuers.map((x, j) => (j === i ? setField(x, k, v) : x)) });
  return (
    <Page
      title="Issuers"
      info="An issuer is an identity provider whose tokens the edge accepts. Its signing keys are fetched from the keys URL, which must be https and may not point at a private or internal address. HMAC signing is not allowed."
    >
      <ReadOnlyNote />
      <Section
        title="JWT issuers"
        label="Auth"
        get={(c) => c.auth}
        set={(c, v) => ({ ...c, auth: v })}
        intro="Identity providers whose tokens the edge accepts. Saving the draft fetches the keys of any issuer that has none yet. Private addresses are refused unless the deployment allows the host."
      >
        {issuers.length === 0 && <p className="text-body">No issuers yet.</p>}
        {issuers.map((is, i) => {
          const p = `auth.issuers[${i}]`;
          const id = typeof is.id === 'string' && is.id ? is.id : undefined;
          return (
            <Entry
              key={i}
              title={id ?? `Issuer ${i + 1}`}
              summary={typeof is.issuer === 'string' ? is.issuer : ''}
              usedBy={[
                ...((d.config.auth.default_accepted ?? []) as Json[]).filter((x) => x === is.id).map(() => 'rules that accept the default issuers'),
                ...configRules(d.config)
                  .filter((r) => ((r.settings.auth as { accepted?: Json[] } | undefined)?.accepted ?? []).includes(is.id))
                  .map((r) => `rule ${r.id}`),
              ]}
              problems={d.at(p).length > 0}
              issues={only(d.at(p), p)}
              remove={`Remove issuer ${id ?? i + 1}`}
              onRemove={() => setAuth({ issuers: issuers.filter((_, j) => j !== i) })}
            >
              <Text label="ID" hint="The name rules use for this issuer, such as auth0." issues={d.at(`${p}.id`)} value={is.id} onChange={(v) => setIssuer(i, 'id', v)} />
              <Text
                label="Issuer"
                hint="Exactly as the iss claim in its tokens, often with a trailing slash, such as https://example.us.auth0.com/."
                issues={d.at(`${p}.issuer`)}
                value={is.issuer}
                onChange={(v) => setIssuer(i, 'issuer', v)}
              />
              <Lines
                label="Audiences"
                item="Audience"
                noun="audience"
                values={is.audiences}
                onChange={(v) => setIssuer(i, 'audiences', v)}
                at={d.at}
                path={`${p}.audiences`}
                placeholder="such as https://api.example.com"
                hint="Values of the token's aud claim to accept, such as https://api.example.com."
              />
              <Text
                label="Keys URL"
                hint="The https address of the issuer's public keys (JWKS), usually ending in /.well-known/jwks.json."
                issues={d.at(`${p}.jwks_url`)}
                value={is.jwks_url}
                onChange={(v) => setIssuer(i, 'jwks_url', v)}
              />
              <Labeled label="Signing algorithm" hint="The identity provider's documentation names it; RS256 is the most common." issues={d.at(`${p}.algorithm`)}>
                <Choice value={is.algorithm as string | undefined} options={schema.data.rules.jwt_algorithms} labels={{}} onChange={(v) => setIssuer(i, 'algorithm', v)} />
              </Labeled>
            </Entry>
          );
        })}
        <div>
          <Button onClick={() => setAuth({ issuers: [...issuers, { id: '', issuer: '', audiences: [''], jwks_url: '' }] })}>+ Add an issuer</Button>
        </div>
        <fieldset className="flex flex-col gap-1 border-t border-line pt-4 text-sm">
          <legend className="font-medium text-heading">Accepted by default</legend>
          <span className="text-body">Issuers an access rule accepts when it ticks none of its own.</span>
          {[...new Set([...ids, ...accepted])].map((id) => (
            <Check
              key={id}
              label={ids.includes(id) ? id : `${id} (does not exist)`}
              checked={accepted.includes(id)}
              onChange={(e) => setAuth({ default_accepted: e.target.checked ? [...accepted, id] : accepted.filter((x) => x !== id) })}
            />
          ))}
          {ids.length === 0 && <span className="text-body">Add an issuer with an ID first.</span>}
          <Errors issues={d.at('auth.default_accepted')} />
        </fieldset>
      </Section>
    </Page>
  );
}

export function Settings({ canManage }: { canManage: boolean }) {
  const d = useDraft();
  const ks = d.config.kill_switch;
  const toggle = (k: 'rate_limit' | 'auth' | 'block') => d.setConfig((c) => ({ ...c, kill_switch: { ...c.kill_switch, [k]: !c.kill_switch[k] } }));
  const schema = useSchema();
  if (!schema.data) return <Pending error={schema.error} />;
  const g = d.config.global;
  const part = (k: string) => (g[k] ?? {}) as JsonObject;
  const setPart = (k: string, v: JsonObject) => d.setConfig((c) => ({ ...c, global: { ...c.global, [k]: v } }));
  const backstop = part('backstop');
  const setBackstop = (k: string, v: Json) => setPart('backstop', setField(backstop, k, v));
  const defaults = g.defaults;
  const floor = part('browser_floor');
  const setFloor = (k: string, v: Json) => {
    const next = setField(floor, k, v);
    d.setConfig((c) => ({ ...c, global: { ...setField(c.global, 'browser_floor', Object.keys(next).length ? next : undefined), defaults: c.global.defaults } }));
  };
  const cdnNames = schema.data.cdn_headers;
  // Unset shows the deployment's default; any change writes the whole list.
  const cdnSet = Array.isArray(g.cdn_trusted_headers);
  const cdnTrusted = cdnSet ? (g.cdn_trusted_headers as string[]).map((h) => h.toLowerCase()) : schema.data.cdn_trusted_default;
  // Entries not in CDN_HEADERS stay in the list but get no checkbox. A listed source header gets a warning on save saying the entry does nothing.
  const cdnStale = cdnSet ? cdnTrusted.filter((n) => !cdnNames.includes(n) && !schema.data.cdn_source_headers.includes(n)) : [];
  const setCdnTrusted = (v: string[] | undefined) => d.setConfig((c) => ({ ...c, global: { ...setField(c.global, 'cdn_trusted_headers', v), defaults: c.global.defaults } }));
  const allowlist = Array.isArray(g.client_allowlist) ? (g.client_allowlist as string[]) : [];
  const setDefault = (k: string, v: Json) => d.setConfig((c) => ({ ...c, global: { ...c.global, defaults: setField(c.global.defaults, k, v) } }));
  const locale = part('locale');
  const setLocale = (k: string, v: Json) => setPart('locale', setField(locale, k, v));
  const supported = ((locale.supported ?? []) as string[]).filter((x) => x !== '');
  const forward = (part('request_headers').forward ?? {}) as JsonObject;
  const setForward = (f: JsonObject) => setPart('request_headers', { ...part('request_headers'), forward: f });
  return (
    <Page title="Settings">
      <ReadOnlyNote />
      <p className="max-w-prose text-body">Everything on this page saves to the draft and goes live when you publish, except {canManage ? 'Rollback guard, Where the edges are and Bans set by people, which apply' : 'Rollback guard, which applies'} as soon as you save.</p>
      <Jump
        links={[
          ['kill-switch', 'Kill switch'],
          ['trusted-clients', 'Trusted client allowlist'],
          ['backstop', 'Backstop'],
          ['requests-in-progress', 'Requests in progress'],
          ['browser-floor', 'Oldest browser version'],
          ...(cdnNames.length > 0 || cdnSet ? [['trusted-cdn-headers', 'Trusted CDN headers'] as [string, string]] : []),
          ['defaults', 'Defaults'],
          ['locale', 'Locale'],
          ['request-headers', 'Request headers'],
          ['rollback-guard', 'Rollback guard'],
          ...(canManage ? ([['edge-place', 'Where the edges are'], ['ban-limits', 'Bans set by people']] as [string, string][]) : []),
        ]}
      />
      <Card
        id="kill-switch"
        title="Kill switch"
        note="Turns enforcement off for every edge. Use it in an incident, not as configuration. It takes effect only after Save draft and Publish, and Publish ships the whole draft, including anyone else's unpublished edits."
      >
        <Editable>
          <div className="flex flex-col gap-3">
            <Check
              label="Disable rate limiting"
              hint="Every rule only counts: Stats still shows requests over a limit, but none is blocked and no penalty starts."
              checked={ks.rate_limit}
              onChange={() => toggle('rate_limit')}
            />
            <Check
              label="Disable JWT checks"
              hint="No token is checked on any route, so routes that require one let every request through, and none reaches the upstream with X-Edge-Auth-Sub."
              checked={ks.auth}
              onChange={() => toggle('auth')}
            />
            <Check
              label="Disable blocking by access rules"
              hint="Every access rule set to block only logs: Stats still counts what it logs, but none gets a 403."
              checked={ks.block ?? false}
              onChange={() => toggle('block')}
            />
          </div>
        </Editable>
      </Card>
      <Card
        id="trusted-clients"
        title="Trusted client allowlist"
        note="Requests from these client IPs skip blocking by access rules and rate limits, and need no JWT. The edge matches the client IP it already takes from your trusted proxies, so a header can't add a client to this list, and the list doesn't change which proxies are trusted. The backstop, CORS, header rules, body limits and timeouts still apply."
        info="Like any change, it takes effect when you save and publish."
      >
        <Editable>
          <div className="flex flex-col gap-3">
            <Notice tone="amber">
              Routes that require a JWT let these clients in without one. A token they do send is still checked: a bad one is refused, and a valid one reaches the upstream with its X-Edge-Auth-* headers as usual. Without a token, the upstream sees an anonymous request.
            </Notice>
            {!allowlist.length && <p className="text-sm text-body">No trusted clients: every request goes through the full policy.</p>}
            <Lines
              label="Client IPs and ranges"
              item="Trusted client"
              noun="client"
              values={g.client_allowlist}
              onChange={(v) => d.setConfig((c) => ({ ...c, global: { ...setField(c.global, 'client_allowlist', v.length ? v : undefined), defaults: c.global.defaults } }))}
              at={d.at}
              path="global.client_allowlist"
              placeholder="such as 203.0.113.7 or 198.51.100.0/24"
              hint="IPv4 or IPv6 addresses and CIDR ranges, up to 100. A range can be no wider than /24 for IPv4 or /48 for IPv6, and ranges must not overlap."
            />
          </div>
        </Editable>
      </Card>
      {/* Two columns on wide screens: these blocks are short and narrow. */}
      <div className="grid gap-5 xl:grid-cols-2 [&>*]:min-w-0">
        <Section
          id="backstop"
          title="Backstop"
          label="Backstop"
          get={(c) => c.global.backstop}
          set={(c, v) => ({ ...c, global: { ...c.global, backstop: v } })}
          intro="The per-IP limit that applies before any rule, in each edge's memory. It stops floods even when Valkey is down."
          info="Each edge counts on its own, so with 10 edges a client can reach 10 times this limit across the fleet. Set it well above real traffic: it is a floor for floods, not a policy."
        >
          <div className="flex flex-col gap-1 text-sm">
            <span className="font-medium text-heading">Allow each IP</span>
            <span className="flex flex-wrap items-center gap-2">
              <label className="contents">
                <span className="sr-only">Backstop limit</span>
                <Count value={backstop.limit} min={1} placeholder="such as 5000" onChange={(v) => setBackstop('limit', v)} />
              </label>
              <span>requests every</span>
              <label className="contents">
                <span className="sr-only">Backstop period</span>
                <Amount value={backstop.period} units={timeUnits.slice(1, 3)} fallback="s" duration onChange={(v) => setBackstop('period', v)} />
              </label>
            </span>
            <span className="text-body">On each edge, such as 5000 requests every 1 second. Periods run from 1 second to 1 hour.</span>
            <Errors issues={d.at('global.backstop.limit')} name="Limit" />
            <Errors issues={d.at('global.backstop.period')} name="Period" />
          </div>
          <Labeled label="Burst" hint="Requests an IP may send at once after a quiet spell, such as 10000." issues={d.at('global.backstop.burst')}>
            <Count value={backstop.burst} min={1} onChange={(v) => setBackstop('burst', v)} />
          </Labeled>
          <Labeled
            label="IPs tracked per edge"
            hint="Such as 1000000. When the table is full, new IPs pass unchecked until tracked ones expire."
            issues={d.at('global.backstop.max_entries')}
          >
            <Count value={backstop.max_entries} min={1} onChange={(v) => setBackstop('max_entries', v)} />
          </Labeled>
        </Section>
        <Card
          id="requests-in-progress"
          title="Requests in progress"
          intro="How many requests each edge works on at once before it answers the rest with the overloaded response."
          info="Each edge's own limit comes from its memory. A number here can only lower it, for example to shed load sooner while an upstream struggles. A larger number has no effect."
        >
          <Editable>
            <Labeled
              label="Maximum requests in progress per edge"
              hint="Leave empty to use each edge's own limit. Streams (WebSocket and SSE) have their own limit and don't count here."
              issues={d.at('global.max_inflight')}
            >
              <Count
                value={g.max_inflight}
                min={1}
                placeholder="each edge's own"
                onChange={(v) => d.setConfig((c) => ({ ...c, global: { ...setField(c.global, 'max_inflight', v), defaults: c.global.defaults } }))}
              />
            </Labeled>
          </Editable>
        </Card>
        <Card
          id="browser-floor"
          title="Oldest browser version"
          intro="Browser versions below these count as outdated, so a rule can act on clients that claim a stale browser."
          info="Match the outdated browser signal in a rule. Real users on devices that can't update still exist, so log first. Raise these about once a year by hand. Safari has no floor because its version follows the operating system."
        >
          <Editable>
            <Labeled label="Chrome and other Chromium browsers" hint="Lowest major version, such as 130. Leave empty for no floor." issues={d.at('global.browser_floor.chromium')}>
              <Count value={floor.chromium} min={1} placeholder="no floor" onChange={(v) => setFloor('chromium', v)} />
            </Labeled>
            <Labeled label="Firefox" hint="Lowest major version, such as 128. Leave empty for no floor." issues={d.at('global.browser_floor.firefox')}>
              <Count value={floor.firefox} min={1} placeholder="no floor" onChange={(v) => setFloor('firefox', v)} />
            </Labeled>
            <Errors issues={d.at('global.browser_floor')} name="Browser floor" />
          </Editable>
        </Card>
        {(cdnNames.length > 0 || cdnSet) && (
          <Card
            id="trusted-cdn-headers"
            title="Trusted CDN headers"
            intro="Headers you declare your CDN sets on every request. A rule on one gets no client-controlled warning, and the signals that read it can be used. The edge doesn't check: where the CDN doesn't set a header, a client can."
          >
            <Editable>
              <fieldset className="flex flex-col gap-2">
                <legend className="text-sm text-body">Trust a header only when your CDN sets it on every request, such as after turning on the Cloudflare feature that adds it. A client can send an untrusted header itself.</legend>
                {cdnNames.map((n) => (
                  <Check key={n} label={n} checked={cdnTrusted.includes(n)} onChange={(e) => setCdnTrusted(e.target.checked ? [...cdnTrusted, n] : cdnTrusted.filter((x) => x !== n))} />
                ))}
              </fieldset>
              {cdnStale.length > 0 && (
                <p className="text-sm">
                  Not in CDN_HEADERS, so not trusted: <span className="font-mono break-all">{cdnStale.join(', ')}</span>
                </p>
              )}
              <Errors issues={d.at('global.cdn_trusted_headers')} name="Trusted CDN headers" />
              {cdnSet ? (
                <div>
                  <Button onClick={() => setCdnTrusted(undefined)}>Use the default</Button>
                </div>
              ) : (
                <Hint>{schema.data.cdn_trusted_default.length > 0 ? `Using the default: ${schema.data.cdn_trusted_default.join(', ')}, which your CDN adds to every request.` : 'Using the default: none trusted.'}</Hint>
              )}
            </Editable>
          </Card>
        )}
        <Section
          id="defaults"
          title="Defaults"
          label="Defaults"
          get={(c) => without(c.global.defaults, 'responses')}
          // Responses are edited under Templates.
          set={(c, v) => ({ ...c, global: { ...c.global, defaults: { ...v, responses: c.global.defaults.responses } } })}
          intro="What applies when no access rule says otherwise."
        >
          <Labeled label="Largest request body" hint="Such as 1 MiB. Larger bodies get the payload too large response." issues={d.at('global.defaults.body_limit')}>
            <Amount value={defaults.body_limit} units={sizeUnits} fallback="MiB" duration={false} onChange={(v) => setDefault('body_limit', v)} />
          </Labeled>
          <Labeled label="Time to send the body" hint="How long a client may take to send its request body, 1 second to 1 hour, such as 30 seconds." issues={d.at('global.defaults.body_read_timeout')}>
            <Amount value={defaults.body_read_timeout} units={timeUnits.slice(0, 3)} fallback="s" duration onChange={(v) => setDefault('body_read_timeout', v)} />
          </Labeled>
          <Labeled label="Upstream timeout" hint="How long to wait for the upstream, 1 second to 1 hour, such as 30 seconds." issues={d.at('global.defaults.upstream_timeout')}>
            <Amount value={defaults.upstream_timeout} units={timeUnits.slice(0, 3)} fallback="s" duration onChange={(v) => setDefault('upstream_timeout', v)} />
          </Labeled>
          <div className="flex flex-col gap-1">
            <Check label="Detect the locale on every request" checked={defaults.locale === true} onChange={(e) => setDefault('locale', e.target.checked)} />
            <span className="text-sm text-body">Needs supported locales under Locale.</span>
            <Errors issues={d.at('global.defaults.locale')} />
          </div>
        </Section>
        <Section
          id="locale"
          title="Locale"
          label="Locale"
          get={(c) => c.global.locale}
          set={(c, v) => ({ ...c, global: { ...c.global, locale: v } })}
          intro="The languages the edge picks from Accept-Language, and the header that tells the upstream which one it picked."
        >
          <Lines
            label="Supported locales"
            item="Supported locale"
            noun="locale"
            values={locale.supported}
            onChange={(v) => setLocale('supported', v.length ? v : undefined)}
            at={d.at}
            path="global.locale.supported"
            placeholder="such as en-AU"
            hint="Language tags as written in Accept-Language, such as en-AU, fr-FR or zh-Hant-TW."
          />
          <Labeled label="Default locale" hint="Used when the request asks for none of the supported ones." issues={d.at('global.locale.default')}>
            <Choice value={(locale.default as string) || undefined} options={supported} labels={{}} empty="None" onChange={(v) => setLocale('default', v)} />
          </Labeled>
          <Text
            label="Header for the upstream"
            hint="Starts with X-Edge-. Empty sends X-Edge-Locale."
            issues={d.at('global.locale.output_header')}
            value={locale.output_header}
            onChange={(v) => setLocale('output_header', v || undefined)}
          />
        </Section>
        <Section
          id="request-headers"
          title="Request headers"
          label="Request headers"
          get={(c) => c.global.request_headers}
          set={(c, v) => ({ ...c, global: { ...c.global, request_headers: v } })}
          intro="Which client headers reach the upstream. Header rules can change this per route."
        >
          <Labeled label="Forward" issues={d.at('global.request_headers.forward.mode')}>
            <Choice
              value={forward.mode as string | undefined}
              options={schema.data.rules.forward_modes}
              // Names are refused with all and required otherwise.
              onChange={(m) => setForward(m === 'all' ? { mode: m } : { ...forward, mode: m, names: forward.names ?? [''] })}
            />
          </Labeled>
          {forward.mode !== 'all' && (
            <Lines
              label="Headers"
              item="Header"
              noun="header"
              values={forward.names}
              onChange={(v) => setForward({ ...forward, names: v })}
              at={d.at}
              path="global.request_headers.forward.names"
              placeholder="such as x-debug"
              hint="Such as x-debug. Keep authorization, cookie and content-type in an allowlist, or the upstream loses them."
            />
          )}
        </Section>
      </div>
      <Guard canManage={canManage} />
      {canManage && <EdgePlace />}
      {canManage && <BanLimits />}
    </Page>
  );
}

// EdgePlace sets where the edges are, which the war room map shows as the
// diamond the lines flow to. It applies at once and is audited.
type Place = { lat: number; long: number; name?: string } | null;
function EdgePlace() {
  const q = useQuery({ queryKey: ['traffic-map'], queryFn: () => api<{ edge: Place }>('GET', '/api/settings/traffic-map') });
  if (!q.data) return <Pending error={q.error} />;
  // Mounted once loaded and kept, so a save's refetch does not reset the form and its notice.
  return <EdgePlaceForm edge={q.data.edge} />;
}

function EdgePlaceForm({ edge }: { edge: Place }) {
  const qc = useQueryClient();
  const [lat, setLat] = useState(edge ? String(edge.lat) : '');
  const [long, setLong] = useState(edge ? String(edge.long) : '');
  const [name, setName] = useState(edge?.name ?? '');
  // The form is not remounted after a save, so whether a place is stored follows the saves.
  const [stored, setStored] = useState(!!edge);
  const save = useMutation({
    mutationFn: (place: Place) => api('PUT', '/api/settings/traffic-map', { edge: place }),
    onSuccess: (_, place) => {
      setStored(place !== null);
      // Emptied only once the clear is saved, so a failed one leaves the place to retry.
      if (place === null) {
        setLat('');
        setLong('');
        setName('');
      }
      return Promise.all([qc.invalidateQueries({ queryKey: ['traffic-map'] }), qc.invalidateQueries({ queryKey: ['traffic'] })]);
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate({ lat: Number(lat), long: Number(long), name: name.trim() });
  };
  const filled = lat.trim() !== '' && long.trim() !== '';
  return (
    <Card
      id="edge-place"
      title="Where the edges are"
      intro="Where the edges run, shown on the war room map as the diamond the lines flow to. Give latitude and longitude in decimal degrees, such as 50.11 and 8.68, and a place name such as Frankfurt. It applies at once and is audited."
    >
      <form onSubmit={submit} className="flex flex-col items-start gap-3">
        <div className="flex flex-wrap gap-3">
          <Input label="Latitude" type="number" step="any" value={lat} onChange={(e) => setLat(e.target.value)} />
          <Input label="Longitude" type="number" step="any" value={long} onChange={(e) => setLong(e.target.value)} />
          <Input label="Place name" maxLength={60} value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <ErrorBox error={save.error} />
        {save.isSuccess && <Notice>Saved.</Notice>}
        <div className="flex gap-2">
          <Button type="submit" variant="primary" disabled={!filled || save.isPending}>
            Save
          </Button>
          <Button
            disabled={!stored || save.isPending}
            onClick={() => save.mutate(null)}
          >
            Clear
          </Button>
        </div>
      </form>
    </Card>
  );
}

// BanLimits sets how long and how many bans people can set. The ceilings in
// the hints are admin's.
type BanSettings = { max_length: Json; max_running: number | '' };
const banWhere = (path: string) => ({ max_length: 'Longest ban', max_running: 'Most at once' })[path] ?? path;
function BanLimits() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['ban-settings'], queryFn: () => api<BanSettings>('GET', '/api/settings/bans') });
  const [edit, setEdit] = useState<BanSettings>();
  useLeaveGuard(edit && 'The limits on bans set by people have changes that are not saved. Leave and lose them?');
  const save = useMutation({
    mutationFn: (sent: BanSettings) => api('PUT', '/api/settings/bans', sent),
    // Edits made while the save ran stay.
    onSuccess: (_, sent) => (setEdit((e) => (e === sent ? undefined : e)), Promise.all([qc.invalidateQueries({ queryKey: ['ban-settings'] }), qc.invalidateQueries({ queryKey: ['bans'] })])),
  });
  if (!q.data) return <Pending error={q.error} />;
  const v = edit ?? q.data;
  return (
    <Card
      id="ban-limits"
      badge={<Badge tone="amber">Applies when saved</Badge>}
      title="Bans set by people"
      intro="Limits on the bans people set on the Banned IPs page. How long a rule bans is set in the rule."
      note="A limit applies to the next ban a person sets or changes. Bans that already run keep their end, even past a lower limit."
    >
      <form onSubmit={(e) => (e.preventDefault(), save.mutate(edit!))} className="flex flex-col items-start gap-3">
        <Labeled label="Longest ban" hint="From 1 minute to 365 days, counted from when the ban is set or changed. Addresses change hands, so put one to block for good in an IP list." issues={[]}>
          <Amount value={v.max_length} units={spanUnits} fallback="d" duration onChange={(x) => setEdit({ ...v, max_length: x })} />
        </Labeled>
        <Labeled label="Most at once" hint="From 1 to 5,000. Every edge holds all of them, and admin reads them all for each edge every second. For more addresses, use an IP list." issues={[]}>
          <input type="number" min={1} max={5000} step={1} className="w-28" value={v.max_running} onChange={(e) => setEdit({ ...v, max_running: e.target.value === '' ? '' : Number(e.target.value) })} />
        </Labeled>
        <ErrorBox error={save.error} where={banWhere} />
        {save.isSuccess && !edit && <Notice>Saved. It applies to the next ban a person sets or changes.</Notice>}
        <div className="flex gap-2">
          <Button type="submit" variant="primary" disabled={!edit || v.max_length === undefined || v.max_running === '' || save.isPending}>
            Save limits
          </Button>
          {edit && <Button onClick={() => (setEdit(undefined), save.reset())}>Discard changes</Button>}
        </div>
      </form>
    </Card>
  );
}

export const guardFields: Field[] = [
  ['enabled', 'false stops automatic rollbacks and alerts.'],
  ['window', 'How much recent traffic each check looks at, at least "1m".'],
  ['min_requests', 'No decision is made on fewer requests than this in the window.'],
  ['evaluate_every', 'How often the guard checks, at least "1s".'],
  ['max_auto_rollbacks_per_publish', 'Automatic rollbacks allowed per publish.'],
  ['step_min_time', 'Minimum time each canary step runs before the next.'],
  ['signals', 'fleet_adoption, edge_5xx_ratio, upstream_5xx_ratio, changed_rule_limited_ratio, unchanged_rule_limited_ratio, p99_latency and auth_failure_ratio.'],
  ['signals.<name>.mode', 'rollback, alert or off.'],
  [
    'signals.<name> thresholds',
    'factor: times the baseline. floor or floor_ms: never trips below it. min_ratio and max_ratio: absolute limits. max_vs_shadow: against the shadow count. after: grace time.',
  ],
];

// Guard settings apply at once, outside the draft, and are audited.
function Guard({ canManage }: { canManage: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['guard'], queryFn: () => api<Json>('GET', '/api/settings/guard') });
  const [edit, setEdit] = useState<Json>();
  const [ok, setOK] = useState(true);
  // Text that never parsed leaves the value unchanged, so discarding it
  // remounts the editor.
  const [resets, setResets] = useState(0);
  const [asJson, setAsJson] = useState(false);
  useLeaveGuard(edit !== undefined || !ok ? 'The rollback guard has changes that are not saved. Leave and lose them?' : undefined);
  const save = useMutation({
    mutationFn: (sent: Json) => api('PUT', '/api/settings/guard', sent),
    // Edits made while the save ran stay, and so does JSON that does not parse yet, which never reached edit.
    onSuccess: (_, sent) => (setEdit((e: Json) => (e === sent && ok ? undefined : e)), qc.invalidateQueries({ queryKey: ['guard'] })),
  });
  if (!q.data) return <Pending error={q.error} />;
  return (
    <Card
      id="rollback-guard"
      badge={<Badge tone="amber">Applies when saved</Badge>}
      title="Rollback guard"
      intro="Watches a canary, or a version just published, and rolls back or alerts when a signal trips. Saved on its own, not with the draft."
      info="For the first minutes after a publish (10 by default), or during a canary, it compares the new version with the old one. Signals only a config change can cause, such as more 5xx, roll back. Signals an attack can also cause, such as more auth failures, only alert."
    >
      {asJson ? (
        <>
          <JsonEditor key={resets} label="Guard settings" value={edit ?? q.data} onChange={setEdit} onValidity={setOK} />
          <Reference fields={guardFields} example={{ edge_5xx_ratio: { mode: 'rollback', factor: 2, floor: 0.01 } }} />
        </>
      ) : (
        <GuardForm value={(edit ?? q.data) as JsonObject} onChange={setEdit} disabled={!canManage} />
      )}
      {/* Back to the form only from JSON that parses, which the form can show. */}
      {canManage && (
        <div className="mt-3">
          <Button disabled={asJson && !ok} onClick={() => setAsJson(!asJson)}>
            {asJson ? 'Use the form' : 'Edit as JSON'}
          </Button>
        </div>
      )}
      <div className="mt-3 flex flex-col items-start gap-2">
        <ErrorBox error={save.error} where={guardWhere} />
        {save.isSuccess && !edit && <Notice>Guard settings saved.</Notice>}
        <ConfirmButton
          variant="primary"
          title="Save guard settings?"
          action="Save guard settings"
          confirm="They apply at once to every canary and new publish, without a publish of their own."
          disabled={!canManage || !edit || !ok || save.isPending}
          onConfirm={() => save.mutate(edit)}
        >
          Save guard settings
        </ConfirmButton>
        {(edit !== undefined || !ok) && (
          <Button
            onClick={() => {
              setEdit(undefined);
              setOK(true);
              setResets((n) => n + 1);
              save.reset();
            }}
          >
            Discard changes
          </Button>
        )}
        <Hint>{!canManage ? 'Your role cannot change guard settings.' : !ok ? 'Fix the JSON to save.' : undefined}</Hint>
      </div>
    </Card>
  );
}
