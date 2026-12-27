# Banned IPs

A ban refuses every request from one address with a 403, on every host and every edge, until it ends, except requests the policy always lets through. There are two kinds:

- **A rule's ban.** A client trips an access rule that sets `ban`, such as a [trap](bots.md#trap-paths) on a path no real visitor opens. It lasts as long as the rule says, up to 30 days, and starts again each time the client trips the rule. See [Banning a client](policy.md#banning-a-client).
- **A person's ban.** You set it on the **Banned IPs** page, for as long as you enter, with a reason. It needs no rule and no publish. The longest is 30 days unless [Settings](settings.md#bans-set-by-people) says otherwise.

For an IPv6 address a ban covers its whole /64, shown by that range's first address. Everyone behind a shared address, such as an office or a mobile network, is refused with it.

To block an address for good, put it in an [IP list](ip-lists.md) that a blocking rule uses. Addresses change hands, so a ban always ends.

## Read the list

The page lists each banned address once, newest first, with why it is banned and when the ban ends.

| Status | What happens to the client now |
| --- | --- |
| **In force** | Its requests are refused. During a [canary](publishing.md#canary) the row says when only one version refuses it |
| **Not in force** | The ban is not refusing its requests, and the row says why: its rule is gone from the live version or no longer bans, the address is on the [trusted client allowlist](policy.md#trusted-clients), the kill switch for blocking is on, or no policy is published. Other rules still apply |
| **Lifted** | A person lifted it in the last 5 minutes. Edges stop refusing the client within a few seconds |
| **Ended** | It ran out or was lifted. Kept for a week, under **Show → Ended in the last week** |

**Show** and **Set by** narrow the list, and the search finds an exact address, or text in an address, a rule or a reason.

An [always-allow](policy.md#always-allow) rule skips bans for the requests it matches. The status does not show that, but the address's own page does.

## Decide on an address

![One banned address](../assets/screenshots/banned-ip.png)

Open an address, or type one under **Check or ban an address**, to see:

- **Now:** whether it is refused, until when, and what may let some of its requests through.
- **Why:** the reason a person gave, or the rule that banned it and the request that last tripped it: host, path, `User-Agent`, country and network number. The page says in words what the rule does in the live version now, which can differ from when it set the ban. The client chose the host, path and `User-Agent`, so they can be false. How often rules banned the address counts from the upgrade that added this page, and starts again after a week without a ban.
- **What else is known:** the IP lists that hold it and the rules that use them, whether it is a [verified crawler](../tour/monitor.md#verified-crawler-ranges), and what in the policy lets it through.
- **Reported by each edge:** the last ban each edge reported.
- **What people did:** who set, changed or lifted a ban on it, from the audit log.

Admin does not count the requests a ban refuses, so the page can't say whether the client is still trying. Search the edge [access log](../operate/monitoring.md#logs) for `client.address` with `edge.action: banned`.

## Ban, change or lift

- **Ban an address:** check it first, then enter how long the ban lasts, in minutes, hours or days, or the date and time it ends, and write a reason. The buttons fill in common lengths. The form shows when the ban will end before you save.
- **Change ban:** enter a new length, counted from now, or a new end, sooner or later, or correct the reason. Changing a rule's ban makes it yours and replaces the rule's end. If the client trips the rule after that, the rule bans it again for the rule's time.
- **Lift ban:** ends every ban on the address, a rule's and a person's. The client is banned again if it trips the rule again, so fix a rule that catches the wrong clients.

Each edge applies a change within a few seconds. Admin does not hear back from each edge, so the page can't confirm it. A lift changes no policy: to let an address through whatever rules say, use the [trusted client allowlist](policy.md#trusted-clients), which needs a publish.

Admin refuses a new ban on:

- an address on the trusted client allowlist, or one an always-allow rule matches or could match, in the live version or a canary, because the edges would let it through,
- your own address, as admin sees it. If you reach admin over a VPN or a private network, admin sees a different address from the one the edges see, so it can't protect you from banning your own public address.

A ban that already runs on such an address can still be changed, because an exemption may cover only some of its requests or part of its /64. The exempt requests get through whatever the end, and the address's page names what exempts it.

People can have at most 1,000 bans running at once. Someone with `settings.manage` can change that number and the longest ban under [Settings → Bans set by people](settings.md#bans-set-by-people). A lower limit never ends or shortens a ban that runs: it applies to the next ban set or changed.

## When admin is down

Edges keep the bans they have, and each ban ends on time. You can't set, change or lift one until admin is back. An edge that starts while admin is down has no bans.

## Permissions

Everyone who can read stats can open the page. Setting, changing and lifting bans needs `ip_lists.manage`, which publishers and admins have. Each is in the audit log as `ban.created`, `ban.updated` or `ban.lifted`. Bans that rules set are not, because clients decide how many there are.
