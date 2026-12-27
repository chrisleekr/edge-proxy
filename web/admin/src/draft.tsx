import { useMutation, type UseMutationResult, useQuery, useQueryClient } from '@tanstack/react-query';
import { createContext, type ReactNode, useCallback, useContext, useEffect, useState } from 'react';
import { api, type Checked, type Config, type Draft, etag, type Issue, type Json, Problem, type Saved } from './api';
import { useBeforeUnload, useLeaveGuard } from './router';
import { Pending } from './ui';

// The draft is one document saved whole with If-Match.
// Screens edit a local copy; Save sends it and the server validates it.

interface Renamed {
  kind: 'rule' | 'list';
  from: string;
  to: string;
}

interface Reason {
  rule: string;
  text: string;
}

interface Edit {
  config: Config;
  tests: Json[];
  // revision is the saved draft it changes.
  revision: number;
}

// Unsaved is what this tab changed.
interface Unsaved {
  edit?: Edit | undefined;
  notes: Reason[];
  // renamed is every rename in the order made; folded gives old name to new.
  renamed: Renamed[];
  // sent is what a running save sends. Until it ends, the rest is only what
  // changed since: a save that lands drops sent, one that fails puts it back.
  sent?: { edit: Edit; before: Unsaved } | undefined;
  // landed is this tab's last save, and the revision it replaced.
  landed?: { edit: Edit; was: number } | undefined;
}

interface DraftState {
  draft: Draft;
  config: Config;
  tests: Json[];
  dirty: boolean;
  // stale: someone saved the draft after these edits started.
  stale: boolean;
  // invalid names the editors holding text that is not JSON.
  invalid: string[];
  // discards counts discards, so editors holding text that never parsed
  // can remount: their value did not change, so they would keep it.
  discards: number;
  // check is the server's check of exactly this config, or undefined while
  // one runs. A saved draft passed it when it was saved.
  check: { checked?: Checked; failed?: string } | undefined;
  // at lists the check's errors for a config path such as
  // global.backstop.limit, and anything inside it, with "config." removed.
  at: (field: string) => Issue[];
  // f must be pure, counters included: React can run it more than once.
  setConfig: (f: (c: Config) => Config) => void;
  setTests: (t: Json[]) => void;
  // pendingNotes are reasons applied with a rule but not yet saved with the draft.
  pendingNotes: Reason[];
  // setNote replaces a rule's pending reason; an empty text takes it away, also
  // from a save that is running and then fails.
  setNote: (rule: string, text: string) => void;
  // renamed are the rules and value lists given a new name since the last
  // save, so what people wrote about them is copied to it.
  renamed: Renamed[];
  // An empty to says it was deleted, so its name can go to another.
  rename: (kind: Renamed['kind'], from: string, to: string) => void;
  markInvalid: (key: string, bad: boolean) => void;
  // landed is this tab's last save as it was sent, under its revision.
  landed: Edit | undefined;
  // save is shared by every screen, so a save outlives a change of page.
  save: UseMutationResult<Saved, Error, void>;
  saving: boolean;
  discard: () => void;
}

const Ctx = createContext<DraftState | null>(null);

export const useDraft = () => useContext(Ctx)!;
export const useOptionalDraft = () => useContext(Ctx);

export const draftKey = ['draft'];

// canon is v as JSON for comparing a form's copy with the server's: keys are
// sorted, and the empty rules of a match-everything expression, which the
// server leaves out, are dropped.
const canon = (v: unknown) =>
  JSON.stringify(v, (k, x: unknown) => {
    if (Array.isArray(x)) return k === 'rules' && x.length === 0 ? undefined : x;
    return typeof x === 'object' && x !== null ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1))) : x;
  });

// useMoved says whether somebody else changed what a form was opened on, which
// pick finds in a config: applying the form would put its old copy over that.
export function useMoved(pick: (c: Config) => unknown) {
  const { config, draft, landed } = useDraft();
  const now = canon(pick(config));
  // What the form was opened on, and the same as the server wrote it back from
  // this tab's own save, such as 24h as 24h0m0s.
  const [own, setOwn] = useState([now]);
  if (landed?.revision === draft.revision && own.includes(canon(pick(landed.config)))) {
    const back = canon(pick(draft.config));
    if (!own.includes(back)) setOwn([...own, back]);
  }
  return !own.includes(now);
}

// ruleBodies maps each rule id to its JSON, across phases. Rule ids are
// unique across phases.
const ruleBodies = (c: Config) =>
  new Map([...(c.config_rules ?? []), ...(c.rate_limit_rules ?? []), ...(c.request_header_rules ?? [])].map((r) => [r.id, canon(r)]));

// explaining keeps the reasons whose rule differs between two configs. A
// reason goes when its rule is back as it was, removed or renamed, so it can't
// attach to a change it doesn't explain.
const explaining = (notes: Reason[], from: Config, to: Config) => {
  const [before, after] = [ruleBodies(from), ruleBodies(to)];
  return notes.filter((n) => after.has(n.rule) && before.get(n.rule) !== after.get(n.rule));
};

const withRename = (rs: Renamed[], { kind, from, to }: Renamed) => {
  // A second rename still starts from the saved name.
  const had = rs.find((r) => r.kind === kind && r.to === from);
  // The saved one gave this name up, so this is a new one, with no saved name.
  if (!had && rs.some((r) => r.kind === kind && r.from === from)) return rs;
  const first = had?.from ?? from;
  return [...rs.filter((r) => r !== had), ...(first === to ? [] : [{ kind, from: first, to }])];
};

const folded = (rs: Renamed[]) => rs.reduce(withRename, []).filter((r) => r.to);

export function DraftProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const [unsaved, setUnsaved] = useState<Unsaved>({ notes: [], renamed: [] });
  const { edit, sent } = unsaved;
  // While edits are unsaved, a save by someone else shows up within 30s, so
  // the stale warning comes before more work goes into them.
  const q = useQuery({ queryKey: draftKey, queryFn: () => api<Draft>('GET', '/api/draft'), refetchInterval: edit ? 30_000 : false });
  const [bad, setBad] = useState<Set<string>>(new Set());
  const [discards, setDiscards] = useState(0);
  const markInvalid = useCallback(
    (key: string, isBad: boolean) =>
      setBad((s) => {
        if (s.has(key) === isBad) return s;
        const n = new Set(s);
        if (isBad) n.add(key);
        else n.delete(key);
        return n;
      }),
    [],
  );
  // Every edit is checked as a save would check it, so a section form can
  // show each problem by its field and Save waits for a clean result.
  const [checked, setChecked] = useState<{ config: Config; checked?: Checked; failed?: string }>();
  // An edit being saved stays checked, so a save that fails can be tried again.
  const editing = (edit ?? sent?.before.edit)?.config;
  useEffect(() => {
    if (!editing) return;
    const ctl = { cancelled: false };
    const run = () =>
      void api<Checked>('POST', '/api/draft/check', { config: editing })
        .then((c) => !ctl.cancelled && setChecked({ config: editing, checked: c }))
        .catch((e: Error) => {
          if (ctl.cancelled) return;
          setChecked({ config: editing, failed: e.message });
          // Save is off until a check gets an answer, so the same edit is tried again.
          t = setTimeout(run, 10_000);
        });
    let t = setTimeout(run, 300);
    return () => {
      ctl.cancelled = true;
      clearTimeout(t);
    };
  }, [editing]);
  // The draft lives only in this tab until saved.
  useBeforeUnload(!!(edit ?? sent));
  useLeaveGuard(bad.size > 0 ? `${[...bad].join(', ')} is not valid JSON. Leave and lose that text?` : undefined);
  // The saved draft on screen, not the cache, which can be newer than what an
  // edit was made on: that edit would overwrite someone's save unseen.
  const drawn: Edit | undefined = q.data && { config: q.data.config, tests: q.data.tests ?? [], revision: q.data.revision };
  const save = useMutation<Saved>({
    // Offline, a save fails at once instead of waiting to send an old copy.
    networkMode: 'always',
    mutationFn: async () => {
      // Edits keep the revision they started from, so saving over someone
      // else's newer save fails with 412 instead of overwriting it.
      const now = edit ?? drawn!;
      const notes = unsaved.notes.filter((n) => n.text);
      const renamed = folded(unsaved.renamed);
      setUnsaved({ notes: [], renamed: [], sent: { edit: now, before: unsaved }, landed: unsaved.landed });
      let res: Saved;
      try {
        res = await api<Saved>('PUT', '/api/draft', { config: now.config, tests: now.tests, notes, renamed }, { 'If-Match': etag(now.revision) });
      } catch (e) {
        // Someone saved first: fetch their revision so the bar says so.
        if (e instanceof Problem && e.status === 412) await qc.invalidateQueries({ queryKey: draftKey });
        setUnsaved((u) => {
          const back = u.edit ?? edit;
          const newer = folded(u.renamed);
          const under = notes.map((n) => ({ ...n, rule: newer.find((r) => r.kind === 'rule' && r.from === n.rule)?.to ?? n.rule })).filter((n) => !u.notes.some((x) => x.rule === n.rule));
          return { edit: back, notes: back ? explaining([...under, ...u.notes], drawn!.config, back.config) : [], renamed: [...unsaved.renamed, ...u.renamed], landed: u.landed };
        });
        throw e;
      }
      // The saved draft replaces what was sent at once, so no screen shows the
      // previous revision while the refetch runs.
      qc.setQueryData<Draft>(draftKey, (d) => d && { ...d, ...now, revision: res.revision });
      setUnsaved((u) => ({ ...u, edit: u.edit && { ...u.edit, revision: res.revision }, sent: undefined, landed: { edit: { ...now, revision: res.revision }, was: now.revision } }));
      await Promise.all([qc.invalidateQueries({ queryKey: draftKey }), ...(renamed.length ? [qc.invalidateQueries({ queryKey: ['texts'] })] : [])]);
      return res;
    },
  });
  if (!q.data || !drawn) return <Pending error={q.error} />;
  const draft = q.data;
  const { config, tests } = edit ?? sent?.edit ?? drawn;
  const check = !edit ? { checked: { errors: [], warnings: [] } } : checked?.config === edit.config ? checked : undefined;
  // An edit typed back to what is saved, or being saved, is no edit: the bar
  // and the leave guard go quiet.
  const change = (f: (c: Edit) => Partial<Edit>) => {
    // The error of a save was about the edit before this one.
    if (!edit && save.isError) save.reset();
    setUnsaved((u) => {
      // An edit begun on the screen before this tab's own save landed, such as one
      // that waited for its text to be parsed, goes on top of that save.
      const base = u.sent?.edit ?? (u.landed?.was === drawn.revision ? u.landed.edit : drawn);
      const was = u.edit ?? base;
      const now = { ...was, ...f(was) };
      const same = now.revision === base.revision && canon([now.config, now.tests]) === canon([base.config, base.tests]);
      return { ...u, edit: same ? undefined : now, notes: explaining(u.notes, base.config, now.config), renamed: same ? [] : u.renamed };
    });
  };
  const errors = (check?.checked?.errors ?? []).map((i) => ({ ...i, path: i.path.replace(/^config\./, '') }));
  const state: DraftState = {
    draft,
    config,
    tests,
    dirty: !!(edit ?? sent),
    // While a save runs its answer says whether someone was first: a refetch may already show it.
    stale: !!edit && !sent && edit.revision !== draft.revision,
    invalid: [...bad],
    discards,
    check,
    at: (f) => errors.filter((i) => i.path === f || i.path.startsWith(`${f}.`) || i.path.startsWith(`${f}[`)),
    markInvalid,
    setConfig: (f) => change((c) => ({ config: f(c.config) })),
    setTests: (t) => change(() => ({ tests: t })),
    pendingNotes: unsaved.notes.filter((n) => n.text),
    setNote: (rule, text) => setUnsaved((u) => ({ ...u, notes: [...u.notes.filter((n) => n.rule !== rule), { rule, text }] })),
    // One made since the last save has no saved texts to show.
    renamed: folded([...(sent?.before.renamed ?? []), ...unsaved.renamed]).filter((r) => (r.kind === 'rule' ? ruleBodies(drawn.config).has(r.from) : Object.hasOwn(drawn.config.global.lists ?? {}, r.from))),
    rename: (kind, from, to) => setUnsaved((u) => ({ ...u, renamed: [...u.renamed, { kind, from, to }] })),
    landed: unsaved.landed?.edit,
    save,
    saving: !!sent || save.isPending,
    discard: () => {
      // A running save can't be called back.
      setUnsaved((u) => ({ notes: [], renamed: [], sent: u.sent }));
      setBad(new Set());
      setDiscards((n) => n + 1);
    },
  };
  return <Ctx.Provider value={state}>{children}</Ctx.Provider>;
}
