# Policy

The pages under **Policy** in the menu: the rules and the shared parts they use. Every change here goes to the draft and reaches the edges when you publish, except IP lists and, on **Settings**, **Rollback guard** and **Where the edges are**, which apply when saved.

## Rules

![Rules](../assets/screenshots/rules.png)

**Rules** shows the three phases and their rules, in order (**Access rules**, **Rate limit rules** and **Request header rules**), each with what it does and the condition it matches.

- **Access rules** decide who gets in and how each request is handled: blocking, token checks, Cross-Origin Resource Sharing (CORS) and timeouts.
- Drag a rule to reorder it.
- Add a rule to a phase with its button, such as **Add access rule** or **Add rate limit rule**, or open one to edit it.
- **Find a rule** shows only the rules whose ID, summary or condition contains what you type, such as `login`, `block` or `/api/`, with how many of each phase's rules are shown.
- A rule with `expires_at`, yours included, shows when it expires.
- A rate limit rule also shows its penalty and what it does when Valkey is down, unless it lets requests through.
- A rule that only logs (a rate limit rule set to `log`, or an access rule whose `block` is `log`) is marked **log only**.
- An [always-allow](../use/policy.md#always-allow) access rule is marked **always allow**.
- For roles that can read stats, each rule has a line of what it did over the [time range](index.md#time-range), such as `1,204 matched · 38 blocked with 429`, with a small chart of its matches. These counts are exact: every request is counted, for the version that served it.
- When several access rules that block match a request, the block is counted on the last one, so an earlier rule can show matches and no blocks.

### Rules for one host

![Rules for one host](../assets/screenshots/rules-host.png)

Under **Rules**, the menu lists **All hosts**, then the hosts some rule names, from the draft so a host you just added shows before you save, then under **Seen in traffic** the 20 busiest hosts of the last 25 hours that have no rules yet, for roles that can read stats. [Find](index.md#find) lists every seen host. Hosts that `hosts` can't hold, such as IPv6 addresses, are left out of both; a rule for one matches `http.host` in its condition. Each host is its own page, `/rules?host=api.example.com`.

- **All hosts** shows only the rules that apply to every host. Under each phase, a line links to every host that has rules in it, with how many.
- **Other host**, on **All hosts** for roles that can edit, opens a host the menu doesn't list, such as one with no traffic yet. Nothing changes until you save a rule with that host.
- A host's page shows each phase in two parts. First the rules for every host, muted, under the note that their counts cover every host, then **For** the host, the host's own rules, which you can reorder.
- A muted rate limit rule reads **replaced by** the host rule that lists it in `replaces`, **where it matches and is checked**: it still counts the requests that rule doesn't match or doesn't check. A muted access rule names each setting, such as `block`, that a host rule **also sets**, and that rule, which wins only on the requests it matches.
- A rule on several hosts reads **also on** the others in each host's page.
- **Add access rule** and the other add buttons on a host's page start the new rule with that host.
- Dragging reorders only the rules shown in that part. In the access and header phases the host's rules always stay after the rules for every host.

See [Rules for one host](../use/policy.md#rules-for-one-host) for what a host rule does.

### Autopilot rules on the rules page

When the live version has [autopilot rules](../use/publishing.md#autopilot-rules), the rate limit card lists them under **Autopilot rules**.

- They are read-only and not in the draft, each marked **autopilot** with when it expires.
- An ID opens the [Autopilot page](../use/autopilot.md#the-autopilot-page) with **Find an autopilot rule** set to it.
- With `config.write`, **Adopt** copies one into the draft as your own rule, without its `ap-` prefix and expiry. Save or discard unsaved changes first.
- An adopted rule reads **adopted, leaves autopilot on next publish** until then.

### A rule's page

![Rule editor](../assets/screenshots/rule-editor.png)

A rule's page starts with what the rule is, for someone who has never seen it. Its settings are under **Condition and settings**, which **Edit rule** opens.

- **The title** is the headline a person wrote, with the rule's ID under it, or the ID when nobody has.
- **The state** says whether the edges run the rule as it is on screen: **Live**, **Edited, not live yet**, **Not live yet**, or that a canary runs it, or runs it differently, for part of the clients. A change to a value list the rule uses counts as an edit.
- **What it does** is a sentence admin writes from the rule. It covers this rule alone: another rule that also matches can override its settings. A condition too long for one sentence follows as a list. It follows every edit; while an edit has a problem, the last sentence stays, marked **Before your last edit**.
- **Why it is here** is written by a person, with **Add** or **Edit**. It saves at once, without a publish. Until someone writes it, the last change's reason shows there. See [Explain a rule](../use/policy.md#explain-a-rule).
- **Last 24 hours**, or the [time range](index.md#time-range) picked, shows what the rule refused or only recorded, when it last did, and any anomaly firing or pending on it, with a link to **Notifications**. The routes it matched most on are counted by whole hours, from the edges' access logs, so they need a [log shipper](../deploy/index.md#8-ship-edge-access-logs-to-admin-optional).
- **Live traffic** shows which of the requests arriving now the rule matches, and what publishing it would change, without a publish. With `config.publish` and `stats.read`, the button is **Test on live traffic**, or **Watch live traffic** for a rule that is live as it is on screen. See [Test a rule on live traffic](../use/policy.md#test-a-rule-on-live-traffic).
- **Past requests**, shown with `config.publish` and `stats.read`, checks the rule on access log lines, from Datadog where admin can read them or pasted. See [Check a rule on past requests](../use/policy.md#check-a-rule-on-past-requests).
- **What it looks for** lists the values behind the sentence: a value list's entries under the headings people gave them, or the rule's own when there are many. It also says how patterns are compared, such as whether capital letters count.
- **What happens then** draws what happens to a request that matches, as steps.
- With `autopilot.manage`, **Investigate** asks the [autopilot](../use/autopilot.md#reading-a-case) about the rule, with an optional question, and opens the case.
- A rule's ID must be unique across all phases. **Apply to draft** stays disabled while another rule has it.
- **Why this change** is optional. **Apply to draft** keeps it with the change, **Save draft** records it in the audit log, and **Publish** copies it to the version if that version changes the rule. Undoing the change or deleting the rule drops it from the draft.
- **Change log** lists the reasons waiting in the saved draft, then each version that added, changed or removed the rule compared with the last version not rolled back, newest first, with its publish message and reasons. A version the guard or an aborted canary took back says **then rolled back**.
- **When incoming requests match** is the rule builder. **Edit expression** switches to text.
- The preview shows the expression as admin renders it, for the builder and for text as you type. Its problems are listed with the rest of the rule's above it.
- A header condition's key suggests the names in [`CDN_HEADERS`](../deploy/edge.md#cdn-headers) that rules can read. Any header name can still be typed.
- Where a condition's field and operator can take a [value list](../use/value-lists.md), **Type values** and **Use a list** switch between values written in the rule and a value list of that field's kind.
- A value list shows what it matches and, with a pattern operator, how many of the rule's 32 conditions it uses.
- **Save as list** turns the values you typed into a new value list and uses it.

The **Applies to** card sets which hosts the rule is for:

- **Hosts** is one host per line, such as `api.example.com`. Empty means every host. A rule opened from a host's page starts with that host.
- **Replaces**, on a rate limit rule, lists rules for every host that stand down where this rule matches and is checked. See [Replacing a shared rule for one host](../use/rate-limiting.md#replacing-a-shared-rule-for-one-host).
- A mistake, such as an uppercase host or a rule that doesn't exist, shows under its line.
- Renaming a replaced rule updates `replaces` in the rules that name it, and deleting it removes the name.
- **Apply to draft** puts a rule for every host above the host rules in the access and header phases.

The **IP lists** field:

- Roles that can read IP lists pick the names from the existing lists, with a **Find a list** search box. Other roles type the names.
- Operators that take several names use checkboxes, the others radio buttons.
- Each option shows whether the list is on, off or on but not downloaded yet.
- A name in the rule that is not a list is shown as no such list.

### Then form

**Then** is a form for what the rule does.

- An access rule's **Action** is **No action**, **Block**, **Log only** or **Always allow**.
- An always-allow rule that does not yet require the client IP, an IP list or a verified crawler offers **Add condition: client is on IP list**, which adds that condition for the list you pick.
- Every fixed value, and every name of something else (a CORS policy, issuer or template), is picked from a list.
- Numbers and durations are a number and a unit.
- A field that does not apply, such as burst for a window algorithm, is not shown.
- A response template is offered only for the kinds of error whose status it uses.
- A new rate limit rule starts as log only.
- **Edit as JSON** shows the same settings as JSON, with **Fields and an example**.
- As you edit, admin checks the draft with the rule in it, exactly as a save would. Each problem appears under its field and in a list at the top, and **Apply to draft** stays disabled until there are none.

### Saving

- **Apply to draft** keeps the change in the browser.
- **Save draft**, in the bar at the top of the screen once you have unsaved edits or the starter draft has never been saved, validates and saves it for everyone.
- You can keep editing and change pages while a save runs. What you change meanwhile stays unsaved until you save again.
- If someone else saves the draft first, the bar says who and when. Discard and redo your changes on their version.
- If the rule or value list you have open changes in the draft meanwhile, **Apply to draft** turns off and the page asks you to open it again.
- When a save fails on a rule, the error links to that rule.

## Value lists

![Value lists](../assets/screenshots/value-lists.png)

Named lists of values that rules share, such as user agents or countries.

- Each list with what it holds (such as **User agents** or **Countries**), how many values and the rules that use it.
- **New value list** opens an empty list. Opening one edits its name, what it holds (only while no rule uses it) and its values, one per line.
- Renaming updates `$name` in every rule that uses it.
- **What the entries mean** groups a list's entries under headings, shown on the page of every rule that uses it. It saves at once, without a publish. See [Explain the entries](../use/value-lists.md#explain-the-entries).
- **Apply to draft** stays off while the change has a problem, including one that would break a rule.
- A change takes effect when you publish.

More: [Value lists](../use/value-lists.md).

## IP lists

![IP lists](../assets/screenshots/ip-lists.png)

Named lists of addresses: your own, typed on the page, and downloaded lists of abusers, cloud providers, crawlers, monitors and CDNs.

- A list allows or blocks nothing by itself; the rule that names it decides.
- Changes reach the edges within about a minute, with no publish.
- **Edit** a list, see the rules that use each one, and check an address with **Is this IP listed?**.

More: [IP lists](../use/ip-lists.md).

## Banned IPs

![Banned IPs](../assets/screenshots/banned-ips.png)

Addresses the edges refuse for a time, because they tripped a rule that bans or a person banned them.

- Each row says whether the client is refused now, why it was banned and when the ban ends, with **Lift ban**.
- Open an address, or check one that is not banned, for the request that tripped the rule, the lists it is on and what people did.
- **Ban** an address for a time you enter, up to 30 days unless **Settings** says otherwise, or **Change ban** to end one sooner or later.
- Edges apply a change within a few seconds, with no publish.

More: [Banned IPs](../use/banned-ips.md).

## Templates

![Templates](../assets/screenshots/templates.png)

The answers the edge sends itself: bad requests, missing tokens, rate limits, timeouts.

- Each template with its status, content types and what uses it, and the template each kind of edge response uses by default.
- **Add default HTML and text pages** adds those bodies to templates that lack them.

![A template](../assets/screenshots/template.png)

- Opening a template shows its status and one tab per body, default first, with a preview filled with sample values.
- **Add content type** adds a body; **Make default** moves a body to the front.

More: [Response templates](../use/templates.md).

## CORS policies

![CORS policies](../assets/screenshots/cors.png)

Which other sites may call your API from their pages.

- Each policy's allowed sites, methods, the headers the page may send and read, whether browsers may send cookies, and how long browsers may reuse a preflight answer.
- An access rule picks a policy for its routes; a policy no rule picks has no effect.

More: [CORS](../use/cors.md).

## Issuers

![Issuers](../assets/screenshots/issuers.png)

The identity providers whose tokens the edge accepts.

- Each JSON Web Token (JWT) issuer's ID, `iss` value, audiences, keys URL and signing algorithm.
- **Accepted by default** sets the issuers a rule accepts when it names none.

More: [Issuers and tokens](../use/tokens.md).

## Editing templates, CORS policies and issuers

Templates, CORS policies and issuers are each a form that edits the draft directly.

- Each one is a line that says what uses it, such as `used by rule api-defaults`, or `not used`. One with a problem opens by itself.
- A template or policy is added by name and removed with its button. Its name cannot be changed.
- Every edit is checked by admin as a save would check it, and **Save draft** stays disabled until there are no problems.
- Each form has **Edit … as JSON**, which shows the same section as JSON.
- Saving warns about a CORS policy no access rule selects, an issuer no rule accepts, and a template nothing sends.

## Settings

![Settings](../assets/screenshots/settings.png)

Policy-wide values, one card each: **Kill switch**, **Trusted client allowlist**, **Backstop**, **Requests in progress**, **Oldest browser version**, **Trusted CDN headers**, **Defaults**, **Locale**, **Request headers**, **Rollback guard**, **Where the edges are** and **Bans set by people**.

- Every card saves to the draft and goes live when you publish, except **Rollback guard**, **Where the edges are** and **Bans set by people**, which apply when saved.
- **Publish** ships the whole draft, including anyone else's unpublished edits.

More: [Settings](../use/settings.md).
