import { useQuery } from '@tanstack/react-query';
import { useContext, useEffect, useRef, useState } from 'react';
import type { RuleGroupType, RuleType } from 'react-querybuilder';
import { api, type Checked, type Config, type Issue, type Json, type JsonObject, type Rendered, type Rule, type Schema, useCan } from '../api';
import { useDraft, useMoved } from '../draft';
import { phaseOf, phases, ruleLink, rulesOf, withRule } from '../phases';
import { leaveOK, Link, navigate, useLeaveGuard, useSearch } from '../router';
import { RuleBuilder, toAST, usePreview } from '../RuleBuilder';
import { RuleDiagram } from '../RuleDiagram';
import { Errors, Lines, RuleForm, setField } from '../RuleForms';
import { ipListsQuery } from './IPLists';
import { Button, CanWrite, Card, CodeEditor, ConfirmButton, Editable, ErrorBox, Hint, Input, Issues, JsonEditor, NotFound, Notice, Page, Pending, ReadOnlyNote, Reference } from '../ui';
import { Investigate } from './Autopilot';
import { LiveTest } from './LiveTest';
import { PastRequests } from './PastRequests';
import { Covers, Lately, LooksFor, Sentence, StateBadge, useDescribed, useTexts, WhyHere } from './RulePage';
import { RuleHistory } from './Versions';

// AllowFix adds the condition an always-allow rule lacks, as an AST node.
function AllowFix({ onAdd }: { onAdd: (list: string) => void }) {
  const canRead = useCan()('stats.read');
  const lists = useQuery({ ...ipListsQuery, enabled: canRead });
  const [pick, setPick] = useState('');
  // Typed lists only: an allow on a downloaded list lets whoever publishes it skip enforcement.
  const names = (lists.data ?? []).filter((l) => l.url === '').map((l) => l.name);
  const list = pick || names[0] || '';
  if (!list)
    return (
      <p className="text-sm text-body">
        Type the addresses in an{' '}
        <Link to="/ip-lists" className="font-medium text-heading underline">
          IP list
        </Link>{' '}
        first, then name it here.
      </p>
    );
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <Button onClick={() => onAdd(list)}>Add condition: client is on IP list</Button>
      <select aria-label="IP list" value={list} onChange={(e) => setPick(e.target.value)}>
        {names.map((n) => (
          <option key={n}>{n}</option>
        ))}
      </select>
    </div>
  );
}

// asGroup wraps a single-condition expression so the builder shows a row.
// The server's AST uses the builder's group and rule shapes.
const asGroup = (e: Json): RuleGroupType => {
  const g = e as Partial<RuleGroupType>;
  return g.rules || g.combinator ? { combinator: 'and', ...g, rules: g.rules ?? [] } : { combinator: 'and', rules: [e as RuleType] };
};

type PhaseKey = NonNullable<ReturnType<typeof phaseOf>>['key'];

// placement is where the check and Apply put the rule, so errors map to it.
const placement = (key: PhaseKey, config: Config, index: number, rule: JsonObject) => withRule(key, config[key] ?? [], index, rule as Rule).index;

// useRuleCheck asks the server to validate the draft with this rule in it,
// exactly as a save would. A result counts only for the input it checked,
// so Apply waits until what is on screen has been checked.
function useRuleCheck(config: Config, key: PhaseKey | undefined, index: number, rule: JsonObject, text: string | undefined, stamp: string) {
  const [res, setRes] = useState<{ stamp: string; config: Config; rule?: Rule; checked?: Checked; failed?: string }>();
  useEffect(() => {
    if (!key) return;
    const ctl = { cancelled: false };
    const base = `config.${key}[${placement(key, config, index, rule)}]`;
    let parsed: Rule | undefined; // the rule with its text, if any, as the server reads it
    const t = setTimeout(() => {
      // Text is parsed first; a syntax error is the rule's problem, not a failed check.
      const expression = text === undefined ? Promise.resolve(rule.expression) : api<{ ast: Json }>('POST', '/api/expr/parse', { text }).then((r) => r.ast);
      expression
        .then(
          (ast) => {
            // Placed as Apply would, so an all-host rule's errors stay on its own path.
            parsed = { ...rule, expression: ast } as Rule;
            const { list: placed } = withRule(key, config[key] ?? [], index, parsed);
            return api<Checked>('POST', '/api/draft/check', { config: { ...config, [key]: placed } });
          },
          (e: Error): Checked => ({ errors: [{ path: `${base}.expression`, message: e.message }], warnings: [] }),
        )
        .then((checked) => !ctl.cancelled && setRes({ stamp, config, checked, ...(parsed ? { rule: parsed } : {}) }))
        .catch((e: Error) => !ctl.cancelled && setRes({ stamp, config, failed: e.message }));
    }, 300);
    return () => {
      ctl.cancelled = true;
      clearTimeout(t);
    };
    // stamp stands for rule and text, which are new objects every render.
    // oxlint-disable-next-line react/exhaustive-deps
  }, [stamp, config, key, index]);
  return res?.stamp === stamp && res.config === config ? res : undefined;
}

// mine keeps the issues for the rule at base, with paths relative to it,
// such as "limit" or "key[1]"; "" is the rule as a whole.
const mine = (issues: Issue[] | undefined, base: string) => (issues ?? []).filter((i) => i.path === base || i.path.startsWith(`${base}.`)).map((i) => ({ ...i, path: i.path.slice(base.length + 1) }));

// RuleEditor edits a rule. A new rule opened from a route (?route=<id>)
// starts with a condition that matches that route.
export function RuleEditor({ phase, id }: { phase: string; id: string }) {
  const [search] = useSearch();
  const route = id ? null : search.get('route');
  const cond = useQuery({
    queryKey: ['route-condition', route],
    queryFn: () => api<{ expression: Json; text: string; host?: string }>('GET', `/api/observed-routes/${route}/condition`),
    enabled: !!route,
  });
  const host = search.get('host') ?? '';
  if (!route) return <Editor phase={phase} id={id} host={host} />;
  if (!cond.data) return <Pending error={cond.error} />;
  return <Editor phase={phase} id={id} host={cond.data.host ?? host} start={cond.data.expression} from={cond.data.text} />;
}

function Editor({ phase, id, host, start, from }: { phase: string; id: string; host: string; start?: Json; from?: string }) {
  const p = phaseOf(phase);
  const d = useDraft();
  const canWrite = useContext(CanWrite);
  const stats = useCan()('stats.read');
  const schema = useQuery({ queryKey: ['schema'], queryFn: () => api<Schema>('GET', '/api/expr/schema'), staleTime: Infinity });
  const find = (c: Config) => p && rulesOf(c, p.key).find((r) => r.id === id);
  const existing = find(d.config);
  const moved = useMoved(find);
  const [ruleID, setRuleID] = useState(existing?.id ?? '');
  // Until it is typed in, the box follows the draft: a save that fails puts its reasons back.
  const [typedWhy, setWhy] = useState<string>();
  const why = typedWhy ?? d.pendingNotes.find((n) => n.rule === existing?.id)?.text ?? '';
  const texts = useTexts();
  const [open, setOpen] = useState(!existing);
  const settings = useRef<HTMLDetailsElement>(null);
  const [query, setQuery] = useState<RuleGroupType>(() => asGroup(existing?.expression ?? start ?? { combinator: 'and', rules: [] }));
  const [rest, setRest] = useState<JsonObject>(() => {
    if (!existing) return { ...p?.blank, ...(host ? { hosts: [host] } : {}) };
    const { id: _, expression: __, ...r } = existing;
    return r;
  });
  const [restOK, setRestOK] = useState(true);
  // Remounts the settings editor when the example replaces its text.
  const [restKey, setRestKey] = useState(0);
  const [text, setText] = useState<string>();
  // textBase is the text as rendered on switching, to tell edits from a look.
  const [textBase, setTextBase] = useState<string>();
  const [exprError, setExprError] = useState<unknown>();
  const [asJSON, setAsJSON] = useState(false);
  // A second click while the text is being parsed would append a new rule twice.
  const applying = useRef(false);
  const preview = usePreview(query, p?.phase ?? 'config', text);
  const snapshot = JSON.stringify({ ruleID, ast: toAST(query), rest });
  const [initial] = useState(snapshot);
  const changed = snapshot !== initial || text !== textBase;
  const list = p ? rulesOf(d.config, p.key) : [];
  const index = existing ? list.indexOf(existing) : list.length;
  const check = useRuleCheck(d.config, p?.key, index, { id: ruleID, expression: toAST(query), ...rest }, text, `${snapshot}\u0000${text ?? ''}`);
  const base = `config.${p?.key}[${p ? placement(p.key, d.config, index, { id: ruleID, expression: toAST(query), ...rest }) : index}]`;
  // A new rule shows problems from its first edit, not before anything is
  // typed; an empty ID is explained by its field's hint. Apply stays off.
  const quiet = (is: Issue[]) => (existing || changed ? is : []).filter((i) => ruleID || i.path !== 'id');
  const all = mine(check?.checked?.errors, base);
  const errors = quiet(all);
  // A rule is worded once it has no problem: words for a wrong rule would be wrong.
  const clean = existing && !changed ? existing : check?.checked && !all.length ? check.rule : undefined;
  const said = useDescribed(d.config, p?.key, clean);
  // The server prefixes errors with config. but not policy warnings.
  const warnings = quiet(mine(check?.checked?.warnings?.map((i) => ({ ...i, path: i.path.replace(/^(?!config\.)/, 'config.') })), base));
  const at = (f: string) => errors.filter((i) => i.path === f || i.path.startsWith(`${f}.`) || i.path.startsWith(`${f}[`));
  const unapplied = changed ? 'This rule has changes not applied to the draft. Leave and lose them?' : undefined;
  useLeaveGuard(unapplied);
  // Back to the host view this editor was opened from, if the rule is still for that host.
  const backTo = (r?: Rule) => (host && (!r || r.hosts?.includes(host)) ? `/rules?host=${encodeURIComponent(host)}` : '/rules');
  const back: [string, string] = [backTo(), 'Back to rules'];
  if (!p) {
    // Someone typed a rule's ID where the list name goes.
    const to = ruleLink(d.config, phase);
    return to ? (
      <NotFound title="Rule not found" back={back}>
        <Link to={to} className="font-medium text-heading underline">
          Open rule {phase}
        </Link>
      </NotFound>
    ) : (
      <NotFound back={back}>There is no rule list called “{phase}”.</NotFound>
    );
  }
  if (id && !existing)
    return (
      <NotFound title="Rule not found" back={back}>
        The draft has no {p.title.toLowerCase().replace(/s$/, '')} called “{id}”. It may have been deleted or renamed.
      </NotFound>
    );
  if (!schema.data) return <Pending error={schema.error} />;

  // Rendered now, not taken from the debounced preview, which can lag the
  // last edit.
  const toText = async () => {
    try {
      const r = await api<Rendered>('POST', '/api/expr/render', { ast: toAST(query), phase: p.phase });
      setText(r.text);
      setTextBase(r.text);
      setExprError(undefined);
    } catch (e) {
      setExprError(e);
    }
  };
  const toBuilder = async () => {
    try {
      const { ast } = await api<{ ast: Json }>('POST', '/api/expr/parse', { text });
      setQuery(asGroup(ast));
      setText(undefined);
      setTextBase(undefined);
      setExprError(undefined);
    } catch (e) {
      setExprError(e);
    }
  };
  // placed is a draft with the rule in it as it is on screen. A renamed
  // rate-limit rule keeps the rules that replace it pointing at it.
  const placed = (c: Config, rule: Rule): Config => {
    const at = existing ? rulesOf(c, p.key).findIndex((r) => r.id === existing.id) : -1;
    const next = { ...c, [p.key]: withRule(p.key, rulesOf(c, p.key), at < 0 ? Infinity : at, rule).list };
    if (!existing || existing.id === rule.id) return next;
    const renamed = (r: Rule) => (r.replaces?.includes(existing.id) ? { ...r, replaces: r.replaces.map((x) => (x === existing.id ? rule.id : x)) } : r);
    return { ...next, rate_limit_rules: next.rate_limit_rules?.map(renamed) ?? null };
  };
  // Text is parsed on apply, so a rule typed as text applies without a trip
  // back through the builder.
  const apply = async () => {
    if (applying.current) return;
    applying.current = true;
    let expression = toAST(query);
    if (text !== undefined) {
      try {
        expression = (await api<{ ast: Json }>('POST', '/api/expr/parse', { text })).ast;
      } catch (e) {
        setExprError(e);
        applying.current = false;
        return;
      }
    }
    // The page's other form, which says why the rule is here, saves on its own.
    if (!leaveOK(unapplied)) {
      applying.current = false;
      return;
    }
    const rule: Rule = { id: ruleID, expression, ...rest };
    // An untouched box says nothing about the reason a running save took with it.
    if (why || typedWhy !== undefined) d.setNote(ruleID, why.trim());
    if (existing && existing.id !== ruleID) d.rename('rule', existing.id, ruleID);
    d.setConfig((c) => placed(c, rule));
    navigate(backTo(rule), { force: true });
  };
  // A deleted rule leaves no dangling replaces behind; the server would refuse the save.
  const remove = () => {
    if (existing) d.rename('rule', existing.id, '');
    d.setConfig((c) => {
      const next = { ...c, [p.key]: rulesOf(c, p.key).filter((r) => r.id !== existing?.id) };
      if (p.key !== 'rate_limit_rules') return next;
      return {
        ...next,
        rate_limit_rules: (next.rate_limit_rules ?? []).map((r) => {
          if (!r.replaces?.includes(existing?.id ?? '')) return r;
          const { replaces: _, ...rest } = r;
          const left = r.replaces.filter((x) => x !== existing?.id);
          return left.length ? { ...rest, replaces: left } : rest;
        }),
      };
    });
    navigate(backTo(), { force: true });
  };
  // Screens, links and Delete find a rule by its ID, so a second rule with
  // the same ID could not be opened or removed on its own.
  const taken = ruleID !== existing?.id && phases.find((x) => rulesOf(d.config, x.key).some((r) => r.id === ruleID));
  const tested = { phase: p.phase, rule: taken ? undefined : clean, config: clean && placed(d.config, clean) };
  const blocked = moved
    ? 'This rule changed in the draft after you opened it. Go back and open it again to edit it as it is now.'
    : !ruleID
      ? 'Give the rule an ID to apply it.'
      : taken
        ? `${taken.title} already has a rule called “${ruleID}”. Pick another ID: each rule's ID must be unique across all phases.`
        : !restOK
          ? 'Fix the JSON under Then to apply.'
          : !check
            ? 'Checking the rule…'
            : check.failed
              ? `Could not check the rule: ${check.failed}. Apply is off until it can be checked.`
              : all.length
                ? `Fix ${all.length === 1 ? 'the problem' : `the ${all.length} problems`} below to apply.`
                : undefined;
  const headline = existing && texts.rule(existing.id)?.body.headline;
  // Half-typed JSON can hold any text here.
  const expires = typeof rest.expires_at === 'string' && !Number.isNaN(Date.parse(rest.expires_at)) ? rest.expires_at : undefined;
  const applyButton = canWrite && (
    <Button variant="primary" disabled={!!blocked} onClick={() => void apply()}>
      Apply to draft
    </Button>
  );
  const applyNote = canWrite && <p className="text-sm text-body">Apply to draft keeps this change in your unsaved draft. Save draft, then Publish, puts it live.</p>;
  const form = (
    <Editable>
      {from && (
        <Notice tone="green">
          Started from a route: <code className="break-all">{from}</code>. A <code>*</code> in a path wildcard also matches deeper paths, so narrow the condition if it should match this route only.
        </Notice>
      )}
      <div className="flex flex-col gap-1">
        <Input
          label="Rule ID"
          info="Unique across all three phases. Stats, the audit log and the rollback guard name the rule by it."
          hint="Lowercase letters, digits, - and _, such as login-per-ip."
          className="max-w-sm"
          value={ruleID}
          onChange={(e) => setRuleID(e.target.value)}
        />
        {/* An empty ID is already explained by the field's own hint. A reader has no Apply, so no reason it is off. */}
        <Hint>{canWrite && !existing && ruleID && blocked}</Hint>
        {!taken && <Errors issues={at('id')} />}
      </div>
      {canWrite && (
        <label className="flex max-w-xl flex-col gap-1 text-sm">
          <span className="font-medium text-heading">Why this change</span>
          <textarea rows={2} maxLength={500} value={why} onChange={(e) => setWhy(e.target.value)} placeholder="such as: too many sign-in attempts from one account" />
          <span className="text-body">Optional. Kept in this rule's change log once the change is saved and published. A reason with nothing changed is not kept.</span>
        </label>
      )}
      {/* Every problem is listed here too, so none hides under a closed section. */}
      <Issues issues={errors.map((i) => ({ ...i, path: i.path || 'rule' }))} />
      {/* The fix follows the problem it fixes. */}
      {text === undefined && errors.some((i) => i.path === 'expression' && i.message.startsWith('an always-allow rule must require')) && (
        <AllowFix onAdd={(name) => setQuery((cur) => {
            const row = { field: 'client.ip_lists', operator: 'in', value: [name] };
            // An "or" or negated group must stay whole, so the new row joins it from outside.
            return cur.combinator === 'and' && !cur.not ? { ...cur, rules: [...cur.rules, row] } : { combinator: 'and', rules: [cur, row] };
          })} />
      )}
      <Issues issues={warnings.map((i) => ({ ...i, path: i.path || 'rule' }))} tone="amber" />
      <Card
        title="When incoming requests match"
        info={
          <>
            Build the condition from fields and operators, or type it with Edit expression. Admin checks it as you go. An empty condition is <code>true</code> and matches every request.
          </>
        }
      >
        {text === undefined ? (
          <div className="flex flex-col gap-3">
            <RuleBuilder schema={schema.data} phase={p.phase} query={query} onChange={setQuery} />
            <div>
              <Button onClick={() => void toText()}>Edit expression</Button>
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-3">
            <CodeEditor
              label="Expression"
              value={text}
              onChange={(t) => {
                setText(t);
                setExprError(undefined);
              }}
            />
            <Hint>
              Such as <code>starts_with(http.request.uri.path, "/api/") and http.request.method in {'{"POST" "PUT"}'}</code>. Use <code>true</code> to match every request.
            </Hint>
            <div>
              <Button onClick={() => void toBuilder()}>Use builder</Button>
            </div>
          </div>
        )}
        <ErrorBox error={exprError} />
        <section aria-label="Preview" className="mt-4 flex flex-col gap-2">
          <h3 className="text-sm font-medium text-heading">Expression preview</h3>
          {/* The server renders against the saved draft, which lacks value lists made here, so problems come from the check of the local draft above. */}
          {preview && 'text' in preview && (
            <>
              <pre data-testid="preview-text" className="whitespace-pre-wrap wrap-anywhere">
                {preview.text}
              </pre>
              {preview.text === 'true' && <p className="text-sm text-body">Matches every request.</p>}
            </>
          )}
          {preview && 'failed' in preview && <Issues issues={[{ path: '', message: preview.failed }]} />}
        </section>
      </Card>
      <Card title="Applies to" intro="Which hosts the rule is for.">
        <div className="flex flex-col gap-4">
          <Lines
            label="Hosts"
            item="Host"
            noun="host"
            path="hosts"
            values={rest.hosts}
            at={at}
            placeholder="api.example.com"
            hint="Only requests to these hosts. Empty means every host. Host access and header rules run after the rules for every host, so they override them."
            onChange={(x) => setRest(setField(rest, 'hosts', x.length ? x : undefined))}
          />
          {p.key === 'rate_limit_rules' && (
            <Lines
              label="Replaces"
              item="Replaced rule"
              noun="replaced rule"
              path="replaces"
              values={rest.replaces}
              at={at}
              placeholder="login-per-ip"
              hint="Rules for every host that stand down where this rule matches and is checked."
              onChange={(x) => setRest(setField(rest, 'replaces', x.length ? x : undefined))}
            />
          )}
        </div>
      </Card>
      <Card title="Then" intro={asJSON ? 'What the rule does, as JSON.' : 'What the rule does. Every choice is checked as you make it.'}>
        {asJSON ? (
          <>
            <JsonEditor key={restKey} label="Rule settings" value={rest} onChange={setRest} onValidity={setRestOK} />
            <Reference
              fields={p.fields}
              example={p.example}
              onUse={() => {
                // The example is an all-host rule; keep this rule's own scope.
                setRest({ ...p.example, ...(rest.hosts ? { hosts: rest.hosts } : {}), ...(rest.replaces ? { replaces: rest.replaces } : {}) });
                setRestOK(true);
                setRestKey((k) => k + 1);
              }}
            />
          </>
        ) : (
          <RuleForm phase={p.phase} value={rest} onChange={setRest} choices={schema.data.rules} config={d.config} at={at} />
        )}
        <div className="mt-4">
          {/* The form cannot show text that does not parse, so JSON must be valid to leave it. */}
          <Button disabled={!restOK} onClick={() => (setAsJSON(!asJSON), setRestKey((k) => k + 1))}>
            {asJSON ? 'Use the form' : 'Edit as JSON'}
          </Button>
        </div>
      </Card>
    </Editable>
  );
  return (
    <Page
      title={existing ? headline || existing.id : `New ${p.title.toLowerCase().replace(/s$/, '')}`}
      actions={
        existing ? (
          <>
            {canWrite && (
              <Button
                onClick={() => {
                  setOpen(true);
                  requestAnimationFrame(() => settings.current?.scrollIntoView());
                }}
              >
                Edit rule
              </Button>
            )}
            <Investigate target={{ rule: existing.id }} name={existing.id} />
            <Button onClick={() => navigate(backTo())}>Back to rules</Button>
          </>
        ) : (
          <>
            <Button onClick={() => navigate(backTo())}>{canWrite ? 'Cancel' : 'Back to rules'}</Button>
            {applyButton}
          </>
        )
      }
    >
      {existing && (
        <div className="-mt-3 flex flex-wrap items-center gap-3">
          {headline && <code>{existing.id}</code>}
          <StateBadge said={said.data} />
        </div>
      )}
      {!existing && <ReadOnlyNote />}
      {!existing && applyNote}
      <div className={existing && stats ? 'grid items-start gap-6 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]' : 'contents'}>
        <Card>
          <div className="flex flex-col gap-4">
            <Sentence q={said} expires={expires} />
            <Covers said={said.data} config={d.config} />
            {existing && <WhyHere id={existing.id} live={!!said.data?.live_version} />}
          </div>
        </Card>
        {existing && stats && <Lately rule={existing} published={!!said.data?.live_version || !!said.data?.canary?.same} />}
      </div>
      <LiveTest {...tested} live={!!said.data?.live && !changed} />
      <PastRequests {...tested} />
      <LooksFor said={said.data} config={d.config} />
      <Card>
        <RuleDiagram phase={p.phase} rule={rest} kill={d.config.kill_switch} />
      </Card>
      {existing ? (
        <details ref={settings} open={open || changed || errors.length > 0} onToggle={(e) => setOpen(e.currentTarget.open)} className="scroll-mt-44 lg:scroll-mt-20">
          <summary className="cursor-pointer font-medium text-heading">Condition and settings</summary>
          <div className="mt-4 flex flex-col gap-6">
            <ReadOnlyNote />
            {applyNote}
            {form}
            {canWrite && (
              <div className="flex flex-wrap items-center gap-3">
                {applyButton}
                <Button onClick={() => navigate(backTo())}>Cancel</Button>
                <ConfirmButton
                  variant="danger"
                  title={`Delete ${existing.id}?`}
                  action="Delete rule"
                  confirm="The rule leaves the draft. Nothing changes in production until the draft is saved and published."
                  onConfirm={remove}
                >
                  Delete rule
                </ConfirmButton>
                <Hint>{blocked}</Hint>
              </div>
            )}
          </div>
        </details>
      ) : (
        form
      )}
      {existing && <RuleHistory id={existing.id} />}
    </Page>
  );
}
