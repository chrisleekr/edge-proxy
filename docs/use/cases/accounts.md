# Accounts

Password guessing often comes from a new address for every guess, so a limit per address never fills up. These rules count by what the request body says instead, such as the username.

Each case has a **Result** table. It is tested: every row is sent in order through a real edge and Valkey holding that case's rule, and the answers must match.

- **Answers:** `401` is a wrong password that reached your app and `200` is a sign-in that worked. The edge stopped the rest: `429` went over the limit, `400` had no value to count by in a rule with `"on_missing_key": "reject"`, and `403` had a body the edge can't read. "10 × 401, then 5 × 429" means the first 10 reached your app and the next 5 didn't.
- **Network:** the Autonomous System (AS) number of the company whose network the request came from. `AS64500` stands for a hosting company the attacker rents addresses from and `AS64501` for Ann's home internet provider.
- **`#`** in a body is a different number in every request.

**Before you start**

- The rules show `"action": "block"` so you can see the result. Start your own copy with `"action": "log"` and switch once **Stats** looks right. See [Before you block](../rate-limiting.md#before-you-block-shadow-mode).
- Express answers `/Login` and `/login/` with its `/login` route [by default](https://expressjs.com/en/5x/api/router/), so each rule names the path twice with `wildcard`, which ignores letter case, once with the slash at the end.
- Change `/login`, the field names and the limits to fit your app. [Count by a body field](../rate-limiting.md#count-by-a-body-field) has every key you can build and how the edge reads the value.
- A rule that counts by `asnum` needs the network number from your CDN:
    - **CloudFront:** add `CloudFront-Viewer-ASN` to the [origin request policy](../../deploy/edge.md#client-ip-presets). The edge always expects that header, so the rule saves without it and then finds no network number on any request.
    - **Cloudflare:** set up [Network number from Cloudflare](../../deploy/edge.md#network-number-from-cloudflare) first. Until then, saving such a rule fails with `asnum has no trusted source configured in this deployment`.
- Add [Refuse sign-ins the edge can't read](#refuse-sign-ins-the-edge-cant-read) where a case lists it under **Also needs**. Without it, a body the edge can't read is counted by IP only, refused or not counted, as `on_missing_key` says, and a rule whose `distinct_of` is a body field never counts it.

Add each rule as described in [How to use a case](index.md#how-to-use-a-case).

## Choose what to count by

An attacker guesses Ann's password from a new address each time, then tries other shapes of attack, while Ann signs in as usual. The same requests run against four rules, each allowing 10 an hour, that count by different keys.

```mermaid
flowchart TD
  req["POST /login for ann"] --> key{"What does the<br/>rule count by?"}
  key -->|"ip"| ip["One count per address<br/>a new address starts at 0"]
  key -->|"account"| acc["One count for ann<br/>attacker and Ann share it"]
  key -->|"account and ip"| accip["One count for ann<br/>per address"]
  key -->|"account and asnum"| accas["One count for ann per network<br/>attacker and Ann are apart"]
```

**Requests**, sent in this order:

| Who | Send | From | Network | Body |
|---|---|---|---|---|
| Attacker on Ann, new addresses | 50 | new each time | AS64500 | `{"username":"ann","password":"guess"}` |
| Ann at home | 1 | 198.51.100.7 | AS64501 | `{"username":"ann","password":"right"}` |
| Ann on the attacker's network | 1 | 198.51.100.8 | AS64500 | `{"username":"ann","password":"right"}` |
| Attacker on Ann, a second network | 50 | new each time | AS64502 | `{"username":"ann","password":"guess"}` |
| Attacker on Bob, one address | 50 | 203.0.113.9 | AS64500 | `{"username":"bob","password":"guess"}` |
| Attacker on a new account each time, one address | 50 | 203.0.113.10 | AS64500 | `{"username":"user-#","password":"guess"}` |

**Result** with each rule:

| Who | [`sign-in-ip`](#choose-what-to-count-by) | [`sign-in-account`](#one-account-no-network-number) | [`sign-in-account-ip`](#one-account-from-one-address) | [`sign-in-account-network`](#one-account-from-many-addresses) |
|---|---|---|---|---|
| Attacker on Ann, new addresses | 50 × 401 | 10 × 401, then 40 × 429 | 50 × 401 | 10 × 401, then 40 × 429 |
| Ann at home | 200 | 429 | 200 | 200 |
| Ann on the attacker's network | 200 | 429 | 200 | 429 |
| Attacker on Ann, a second network | 50 × 401 | 50 × 429 | 50 × 401 | 10 × 401, then 40 × 429 |
| Attacker on Bob, one address | 10 × 401, then 40 × 429 | 10 × 401, then 40 × 429 | 10 × 401, then 40 × 429 | 10 × 401, then 40 × 429 |
| Attacker on a new account each time, one address | 10 × 401, then 40 × 429 | 50 × 401 | 50 × 401 | 50 × 401 |

**Which one to use**

| You want to | Use | Is Ann locked out? |
|---|---|---|
| Stop guesses on one account from many addresses, and your CDN sends the network number | `sign-in-account-network` | Only on a network the attacker is using |
| Do the same without the network number | `sign-in-account` | Yes, everywhere, while the attack runs |
| Slow one address down on one account without ever locking Ann out elsewhere | `sign-in-account-ip` | Only on the attacker's address |
| Stop one address trying many accounts | `sign-in-ip`, next to one of the others | Only on the attacker's address |
| Stop one network trying many accounts | [One network trying many accounts](#one-network-trying-many-accounts) | Only on a network the attacker is using |

Start with `sign-in-account-network` and `sign-in-ip` together. Rules are separate counts, and a request is stopped when any blocking rule is over its limit.

**Rule** · Rate limit rule, ID `sign-in-ip`

When:

```text
http.request.method eq "POST" and (http.request.uri.path wildcard "/login" or http.request.uri.path wildcard "/login/")
```

Then:

```json
{
  "algorithm": "sliding_window",
  "limit": 10,
  "period": "1h",
  "key": ["ip"],
  "on_missing_key": "fallback_ip",
  "action": "block",
  "fail_mode": "open"
}
```

**Prove it** with this policy test:

```json
[
  {
    "name": "a sign-in is counted",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/login",
      "asn": 64500,
      "headers": {"content-type": "application/json"},
      "body": "{\"username\":\"ann\",\"password\":\"guess\"}"
    },
    "expect": {"rejected": "", "rate_limit_rules": ["sign-in-ip"]}
  },
  {
    "name": "loading the sign-in page is not",
    "request": {"host": "www.example.com", "path": "/login"},
    "expect": {"rate_limit_rules": []}
  }
]
```

**What it doesn't stop, and what to watch**

- Guesses that each use a new address, as the first row shows.
- People behind one shared address, such as an office, share its 10. Run the rule on `"action": "log"` first, and raise the limit until addresses you know are real stop appearing in **Stats**, which lists only those over the limit.
- None of the four rules stops guesses that each use a new address and a new account. [One network trying many accounts](#one-network-trying-many-accounts) does, while they come from few networks. When the network is new each time too, no count repeats, so look at [Bot detection](../bots.md).

## One account from many addresses

Someone guesses Ann's password, with a new address for every guess. Count per username and network: the attacker's network runs out of guesses, and Ann still signs in from home.

**Rule** · Rate limit rule, ID `sign-in-account-network`

When:

```text
http.request.method eq "POST" and (http.request.uri.path wildcard "/login" or http.request.uri.path wildcard "/login/")
```

Then:

```json
{
  "algorithm": "sliding_window",
  "limit": 10,
  "period": "1h",
  "key": ["body_json:username", "asnum"],
  "on_missing_key": "fallback_ip",
  "action": "block",
  "fail_mode": "open"
}
```

**Also needs** the [site-wide ceiling per IP](rate-limits.md#set-a-site-wide-ceiling-per-ip), once per policy: a client can write any value it likes in a body, so a rule that counts by one is refused without it. And [Refuse sign-ins the edge can't read](accounts.md#refuse-sign-ins-the-edge-cant-read), also once: a body the edge can't read has no username to count, and saving warns about it.

**Result**

| Who | Send | From | Network | Body | Answer |
|---|---|---|---|---|---|
| Attacker | 15 | new each time | AS64500 | `{"username":"ann","password":"guess"}` | 10 × 401, then 5 × 429 |
| Ann at home | 1 | 198.51.100.7 | AS64501 | `{"username":"ann","password":"right"}` | 200 |
| Attacker, other letter case and spaces | 1 | new each time | AS64500 | `{"username":" ANN ","password":"guess"}` | 429 |
| Attacker, a slash after the path | 1 | new each time | AS64500 | `{"username":"ann","password":"guess"}`, posted to `/login/` | 429 |
| Attacker, the path in other letter case | 1 | new each time | AS64500 | `{"username":"ann","password":"guess"}`, posted to `/Login` | 429 |
| Attacker, a second username to hide the first | 1 | new each time | AS64500 | `{"username":"user-#","username":"ann","password":"guess"}` | 429 |
| Attacker, a second network | 15 | new each time | AS64502 | `{"username":"ann","password":"guess"}` | 10 × 401, then 5 × 429 |
| Attacker on Bob | 1 | new each time | AS64500 | `{"username":"bob","password":"guess"}` | 401 |
| Attacker, no network number from the CDN | 15 | new each time | none | `{"username":"ann","password":"guess"}` | 15 × 401 |

**Prove it** with this policy test:

```json
[
  {
    "name": "a sign-in is counted",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/login",
      "asn": 64500,
      "headers": {"content-type": "application/json"},
      "body": "{\"username\":\"ann\",\"password\":\"guess\"}"
    },
    "expect": {"rejected": "", "rate_limit_rules": ["per-ip", "sign-in-account-network"]}
  },
  {
    "name": "loading the sign-in page is not",
    "request": {"host": "www.example.com", "path": "/login"},
    "expect": {"rate_limit_rules": ["per-ip"]}
  }
]
```

**What it doesn't stop, and what to watch**

- Every network gets its own 10. An attacker on 20 networks gets 200 guesses an hour. To cap the total, add [`sign-in-account`](#one-account-no-network-number) with a much higher limit, such as 100 a day.
- Ann is stopped too when she signs in from the network the attacker uses, such as the same mobile carrier.
- Without a network number, the request is counted by IP alone, as the last row shows. Keep `fallback_ip` here: with `reject`, every sign-in would get 400 if your CDN stopped sending the number.

## One account, no network number

The same attack, but your CDN doesn't send the network number. Count per username alone. This stops the attacker on every network, and **it also locks Ann out** until the count goes down.

**Rule** · Rate limit rule, ID `sign-in-account`

When:

```text
http.request.method eq "POST" and (http.request.uri.path wildcard "/login" or http.request.uri.path wildcard "/login/")
```

Then:

```json
{
  "algorithm": "sliding_window",
  "limit": 10,
  "period": "1h",
  "key": ["body_json:username"],
  "on_missing_key": "reject",
  "action": "block",
  "fail_mode": "open"
}
```

**Also needs** the [site-wide ceiling per IP](rate-limits.md#set-a-site-wide-ceiling-per-ip), once per policy: a client can write any value it likes in a body, so a rule that counts by one is refused without it.

**Result**

| Who | Send | From | Network | Body | Answer |
|---|---|---|---|---|---|
| Attacker | 15 | new each time | AS64500 | `{"username":"ann","password":"guess"}` | 10 × 401, then 5 × 429 |
| Attacker, a second network | 5 | new each time | AS64502 | `{"username":"ann","password":"guess"}` | 5 × 429 |
| Ann at home, right password | 1 | 198.51.100.7 | AS64501 | `{"username":"ann","password":"right"}` | 429 |
| Bob | 1 | 198.51.100.9 | AS64501 | `{"username":"bob","password":"right"}` | 200 |
| A list instead of a username | 1 | new each time | AS64500 | `{"username":["ann"],"password":"guess"}` | 400 |
| No username | 1 | new each time | AS64500 | `{"password":"guess"}` | 400 |

**Prove it** with this policy test:

```json
[
  {
    "name": "a sign-in is counted",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/login",
      "headers": {"content-type": "application/json"},
      "body": "{\"username\":\"ann\",\"password\":\"guess\"}"
    },
    "expect": {"rejected": "", "rate_limit_rules": ["per-ip", "sign-in-account"]}
  },
  {
    "name": "a sign-in without a username is refused",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/login",
      "headers": {"content-type": "application/json"},
      "body": "{\"password\":\"guess\"}"
    },
    "expect": {"rejected": "rate_limit_key"}
  },
  {
    "name": "loading the sign-in page is not",
    "request": {"host": "www.example.com", "path": "/login"},
    "expect": {"rate_limit_rules": ["per-ip"]}
  }
]
```

**What it doesn't stop, and what to watch**

- Anyone can lock Ann out on purpose with 10 requests an hour. Use a limit well above what a person needs, or [`sign-in-account-network`](#one-account-from-many-addresses) once your CDN sends the number.
- One password tried on many accounts. Each account has its own count.

## One account from one address

One address works through passwords for one account. Count per username and address. Nobody on another address is affected, and one person mistyping doesn't use up the count of others behind the same office address.

**Rule** · Rate limit rule, ID `sign-in-account-ip`

When:

```text
http.request.method eq "POST" and (http.request.uri.path wildcard "/login" or http.request.uri.path wildcard "/login/")
```

Then:

```json
{
  "algorithm": "sliding_window",
  "limit": 10,
  "period": "1h",
  "key": ["body_json:username", "ip"],
  "on_missing_key": "reject",
  "action": "block",
  "fail_mode": "open"
}
```

**Result**

| Who | Send | From | Network | Body | Answer |
|---|---|---|---|---|---|
| Attacker | 15 | 203.0.113.9 | AS64500 | `{"username":"ann","password":"guess"}` | 10 × 401, then 5 × 429 |
| Ann at home | 1 | 198.51.100.7 | AS64501 | `{"username":"ann","password":"right"}` | 200 |
| Bob, same address as the attacker | 1 | 203.0.113.9 | AS64500 | `{"username":"bob","password":"right"}` | 200 |
| Attacker, new addresses | 15 | new each time | AS64500 | `{"username":"ann","password":"guess"}` | 15 × 401 |

**Prove it** with this policy test:

```json
[
  {
    "name": "a sign-in is counted",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/login",
      "headers": {"content-type": "application/json"},
      "body": "{\"username\":\"ann\",\"password\":\"guess\"}"
    },
    "expect": {"rejected": "", "rate_limit_rules": ["sign-in-account-ip"]}
  },
  {
    "name": "loading the sign-in page is not",
    "request": {"host": "www.example.com", "path": "/login"},
    "expect": {"rate_limit_rules": []}
  }
]
```

**What it doesn't stop, and what to watch**

- An attacker who changes address, as the last row shows.
- One address trying many accounts, since each account starts a new count. Add [`sign-in-ip`](#choose-what-to-count-by) for that.

## Count only failed sign-ins

People who sign in often with the right password shouldn't use up a limit meant for guessing. Count only the `401` answers your app sends.

**Rule** · Rate limit rule, ID `failed-sign-ins`

When:

```text
http.request.method eq "POST" and (http.request.uri.path wildcard "/login" or http.request.uri.path wildcard "/login/")
```

Then:

```json
{
  "algorithm": "sliding_window",
  "limit": 10,
  "period": "1h",
  "key": ["body_json:username", "asnum"],
  "on_missing_key": "fallback_ip",
  "action": "block",
  "fail_mode": "open",
  "count_statuses": ["401"]
}
```

**Also needs** the [site-wide ceiling per IP](rate-limits.md#set-a-site-wide-ceiling-per-ip), once per policy: a client can write any value it likes in a body, so a rule that counts by one is refused without it. And [Refuse sign-ins the edge can't read](accounts.md#refuse-sign-ins-the-edge-cant-read), also once: a body the edge can't read has no username to count, and saving warns about it.

**Result**

| Who | Send | From | Network | Body | Answer |
|---|---|---|---|---|---|
| Attacker | 15 | new each time | AS64500 | `{"username":"ann","password":"guess"}` | 11 × 401, then 4 × 429 |
| Ann at home | 1 | 198.51.100.7 | AS64501 | `{"username":"ann","password":"right"}` | 200 |
| Ann on the attacker's network | 1 | 198.51.100.8 | AS64500 | `{"username":"ann","password":"right"}` | 429 |
| Bob, right password every time | 30 | 198.51.100.9 | AS64500 | `{"username":"bob","password":"right"}` | 30 × 200 |

The 11th guess still gets through, because the edge learns that it failed only from the answer.

**Prove it** with this policy test:

```json
[
  {
    "name": "a sign-in is checked by the rule",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/login",
      "asn": 64500,
      "headers": {"content-type": "application/json"},
      "body": "{\"username\":\"ann\",\"password\":\"guess\"}"
    },
    "expect": {"rejected": "", "rate_limit_rules": ["per-ip", "failed-sign-ins"]}
  },
  {
    "name": "loading the sign-in page is not",
    "request": {"host": "www.example.com", "path": "/login"},
    "expect": {"rate_limit_rules": ["per-ip"]}
  }
]
```

**What it doesn't stop, and what to watch**

- **Each edge counts on its own.** With 4 edges, an attacker can get up to 4 times as many wrong guesses before every edge stops them. See [Counting responses](../rate-limiting.md#counting-responses).
- An app that answers a wrong password with `200` and an error in the page. Nothing is counted then, so use [`sign-in-account-network`](#one-account-from-many-addresses).

## One network trying many accounts

Someone has a list of stolen usernames and passwords and tries each once. No account is tried twice, so a count per account never fills up. Count how many **different** usernames each network sends.

**Rule** · Rate limit rule, ID `accounts-per-network`

When:

```text
http.request.method eq "POST" and (http.request.uri.path wildcard "/login" or http.request.uri.path wildcard "/login/")
```

Then:

```json
{
  "algorithm": "distinct",
  "distinct_of": "body_json:username",
  "limit": 20,
  "period": "1h",
  "key": ["asnum"],
  "on_missing_key": "fallback_ip",
  "action": "block",
  "fail_mode": "open"
}
```

**Also needs** [Refuse sign-ins the edge can't read](accounts.md#refuse-sign-ins-the-edge-cant-read), once per policy: a body the edge can't read has no username to count, and saving warns about it.

**Result**

| Who | Send | From | Network | Body | Answer |
|---|---|---|---|---|---|
| Ann, again and again | 30 | 198.51.100.7 | AS64501 | `{"username":"ann","password":"right"}` | 30 × 200 |
| Attacker, a new account each time | 40 | new each time | AS64500 | `{"username":"user-#","password":"guess"}` | 20 × 401, then 20 × 429 |
| Ann on the attacker's network | 1 | 198.51.100.8 | AS64500 | `{"username":"ann","password":"right"}` | 429 |
| Ann at home | 1 | 198.51.100.7 | AS64501 | `{"username":"ann","password":"right"}` | 200 |

The number of different values is an [estimate](../rate-limiting.md#distinct), so the limit can act a little early or late.

**Prove it** with this policy test:

```json
[
  {
    "name": "a sign-in is counted",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/login",
      "asn": 64500,
      "headers": {"content-type": "application/json"},
      "body": "{\"username\":\"ann\",\"password\":\"guess\"}"
    },
    "expect": {"rejected": "", "rate_limit_rules": ["accounts-per-network"]}
  },
  {
    "name": "loading the sign-in page is not",
    "request": {"host": "www.example.com", "path": "/login"},
    "expect": {"rate_limit_rules": []}
  }
]
```

**What it doesn't stop, and what to watch**

- **A big internet provider or mobile carrier is one network with many real customers.** Over the limit, all of them are refused until the period ends. Run the rule on `"action": "log"` first: **Stats** then lists the networks that go over the limit. Raise the limit until real networks stop appearing there, then switch to `block`. Or add `and ip.src.asnum in {64500 64502}` to the When text to apply the rule only to hosting networks you name.
- An attacker who spreads the list over many networks and stays under the limit on each.
- A request with no username, or with a list in its place, isn't counted by this rule.

## One account used from many networks

One account signs in from many networks within an hour: a shared password, a stolen one, or an attack spread over networks. Count how many **different** networks each username comes from.

**Rule** · Rate limit rule, ID `networks-per-account`

When:

```text
http.request.method eq "POST" and (http.request.uri.path wildcard "/login" or http.request.uri.path wildcard "/login/")
```

Then:

```json
{
  "algorithm": "distinct",
  "distinct_of": "asnum",
  "limit": 3,
  "period": "1h",
  "key": ["body_json:username"],
  "on_missing_key": "reject",
  "action": "block",
  "fail_mode": "open"
}
```

**Also needs** the [site-wide ceiling per IP](rate-limits.md#set-a-site-wide-ceiling-per-ip), once per policy: a client can write any value it likes in a body, so a rule that counts by one is refused without it.

**Result**

| Who | Send | From | Network | Body | Answer |
|---|---|---|---|---|---|
| Ann, always from home | 20 | 198.51.100.7 | AS64501 | `{"username":"ann","password":"right"}` | 20 × 200 |
| Attacker, a new network each time | 10 | new each time | new each time | `{"username":"ann","password":"guess"}` | 2 × 401, then 8 × 429 |
| Ann at home | 1 | 198.51.100.7 | AS64501 | `{"username":"ann","password":"right"}` | 429 |
| Bob at home | 1 | 198.51.100.9 | AS64501 | `{"username":"bob","password":"right"}` | 200 |

Ann's home network is the first of the three, so the attacker gets two more. After that **Ann is locked out too**, until the hour that began with her first sign-in ends. Keep this rule on `"action": "log"` and use it to find accounts to look at, unless you accept that.

**Prove it** with this policy test:

```json
[
  {
    "name": "a sign-in is counted",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/login",
      "asn": 64500,
      "headers": {"content-type": "application/json"},
      "body": "{\"username\":\"ann\",\"password\":\"guess\"}"
    },
    "expect": {"rejected": "", "rate_limit_rules": ["per-ip", "networks-per-account"]}
  },
  {
    "name": "loading the sign-in page is not",
    "request": {"host": "www.example.com", "path": "/login"},
    "expect": {"rate_limit_rules": ["per-ip"]}
  }
]
```

**What it doesn't stop, and what to watch**

- Many guesses from one or two networks. Use [`sign-in-account-network`](#one-account-from-many-addresses) for those.
- A request that arrives without a network number isn't counted by this rule. If the header is set up but your CDN never sends it, the rule saves and counts nothing.

## Messages to one mailbox or phone

Someone submits Ann's address to your password reset form over and over, and your app sends her an email each time. Limit how many requests one mailbox can get a day. The same rule with `body_json:phone` limits one-time code text messages, which also cost you money.

**Rule** · Rate limit rule, ID `reset-per-mailbox`

When:

```text
http.request.method eq "POST" and (http.request.uri.path wildcard "/password-reset" or http.request.uri.path wildcard "/password-reset/")
```

Then:

```json
{
  "algorithm": "sliding_window",
  "limit": 5,
  "period": "24h",
  "key": ["body_json:email"],
  "on_missing_key": "reject",
  "action": "block",
  "fail_mode": "open"
}
```

**Also needs** the [site-wide ceiling per IP](rate-limits.md#set-a-site-wide-ceiling-per-ip), once per policy: a client can write any value it likes in a body, so a rule that counts by one is refused without it.

**Result**

| Who | Send | From | Network | Body | Answer |
|---|---|---|---|---|---|
| Attacker | 8 | new each time | AS64500 | `{"email":"ann@example.com"}` | 5 × 200, then 3 × 429 |
| Attacker, other letter case | 1 | new each time | AS64500 | `{"email":"Ann@Example.com"}` | 429 |
| Ann | 1 | 198.51.100.7 | AS64501 | `{"email":"ann@example.com"}` | 429 |
| Bob | 1 | 198.51.100.9 | AS64501 | `{"email":"bob@example.com"}` | 200 |
| Attacker, a tagged address | 1 | new each time | AS64500 | `{"email":"ann+1@example.com"}` | 200 |

Here `200` means your app accepted the request and sends the message.

**Prove it** with this policy test:

```json
[
  {
    "name": "a reset is counted",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/password-reset",
      "headers": {"content-type": "application/json"},
      "body": "{\"email\":\"ann@example.com\"}"
    },
    "expect": {"rejected": "", "rate_limit_rules": ["per-ip", "reset-per-mailbox"]}
  },
  {
    "name": "a reset without an email is refused",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/password-reset",
      "headers": {"content-type": "application/json"},
      "body": "{}"
    },
    "expect": {"rejected": "rate_limit_key"}
  }
]
```

**What it doesn't stop, and what to watch**

- Ann can't ask for a reset herself once someone has used up her 5.
- Spellings that your mail provider delivers to one mailbox, such as `ann+1@example.com`, or a phone number written with and without spaces. Each is its own count, so have your app check the format first.
- Messages to many different mailboxes. Add a limit per IP on the same path.

## A form sign-in page

Your sign-in page is a plain HTML form, so the body is `username=ann&password=...` and not JSON. Use `body_form` instead of `body_json`. Everything else works the same.

**Rule** · Rate limit rule, ID `form-sign-in-account-network`

When:

```text
http.request.method eq "POST" and (http.request.uri.path wildcard "/login" or http.request.uri.path wildcard "/login/")
```

Then:

```json
{
  "algorithm": "sliding_window",
  "limit": 10,
  "period": "1h",
  "key": ["body_form:username", "asnum"],
  "on_missing_key": "fallback_ip",
  "action": "block",
  "fail_mode": "open"
}
```

**Also needs** the [site-wide ceiling per IP](rate-limits.md#set-a-site-wide-ceiling-per-ip), once per policy: a client can write any value it likes in a body, so a rule that counts by one is refused without it. And [Refuse sign-ins the edge can't read](accounts.md#refuse-sign-ins-the-edge-cant-read), also once: a body the edge can't read has no username to count, and saving warns about it.

**Result**

| Who | Send | From | Network | Body | Answer |
|---|---|---|---|---|---|
| Attacker | 15 | new each time | AS64500 | `username=ann&password=guess` | 10 × 401, then 5 × 429 |
| Ann at home | 1 | 198.51.100.7 | AS64501 | `username=ann&password=right` | 200 |
| Attacker, the same username as JSON | 1 | new each time | AS64500 | `{"username":"ann","password":"guess"}` | 401 |
| Attacker, a list beside the username | 1 | new each time | AS64500 | `username=ann&username[]=x&password=guess` | 401 |

**Prove it** with this policy test:

```json
[
  {
    "name": "a form sign-in is counted",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/login",
      "asn": 64500,
      "headers": {"content-type": "application/x-www-form-urlencoded"},
      "body": "username=ann&password=guess"
    },
    "expect": {"rejected": "", "rate_limit_rules": ["per-ip", "form-sign-in-account-network"]}
  },
  {
    "name": "loading the sign-in page is not",
    "request": {"host": "www.example.com", "path": "/login"},
    "expect": {"rate_limit_rules": ["per-ip"]}
  }
]
```

**What it doesn't stop, and what to watch**

- JSON sign-ins to the same path, as the third row shows: the form field is missing, so they are counted by IP alone. If your app takes both, add [`sign-in-account-network`](#one-account-from-many-addresses) as well.
- A form that repeats the name, such as `username=bob&username=ann`, or adds a list, as the last row shows. The edge finds no single value, so it is counted by IP alone.
- **Express 5's default form parser** reads that last row as the plain username `ann`, so a check in the app sees nothing wrong. If your app uses it, add a second blocking rule on the same path with `"key": ["body_form:username"]`, `"on_missing_key": "reject"` and a high limit, such as 100 a day: it answers such a form with 400. It refuses JSON sign-ins too, so use it only where the path takes nothing but forms. See [Where your app may read it differently](../rate-limiting.md#how-the-value-is-read).

## A nested field

Your app reads the sign-in name from inside another object, such as `{"user": {"email": "..."}}`. Write the path with dots. A form field named `user[email]` is `body_form:user.email`.

**Rule** · Rate limit rule, ID `nested-account-network`

When:

```text
http.request.method eq "POST" and (http.request.uri.path wildcard "/login" or http.request.uri.path wildcard "/login/")
```

Then:

```json
{
  "algorithm": "sliding_window",
  "limit": 10,
  "period": "1h",
  "key": ["body_json:user.email", "asnum"],
  "on_missing_key": "fallback_ip",
  "action": "block",
  "fail_mode": "open"
}
```

**Also needs** the [site-wide ceiling per IP](rate-limits.md#set-a-site-wide-ceiling-per-ip), once per policy: a client can write any value it likes in a body, so a rule that counts by one is refused without it. And [Refuse sign-ins the edge can't read](accounts.md#refuse-sign-ins-the-edge-cant-read), also once: a body the edge can't read has no username to count, and saving warns about it.

**Result**

| Who | Send | From | Network | Body | Answer |
|---|---|---|---|---|---|
| Attacker | 15 | new each time | AS64500 | `{"user":{"email":"ann@example.com"},"password":"guess"}` | 10 × 401, then 5 × 429 |
| Attacker, a decoy at the top level | 1 | new each time | AS64500 | `{"email":"user-#@example.com","user":{"email":"ann@example.com"},"password":"guess"}` | 429 |
| Ann at home | 1 | 198.51.100.7 | AS64501 | `{"user":{"email":"ann@example.com"},"password":"right"}` | 200 |

**Prove it** with this policy test:

```json
[
  {
    "name": "a sign-in is counted",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/login",
      "asn": 64500,
      "headers": {"content-type": "application/json"},
      "body": "{\"user\":{\"email\":\"ann@example.com\"},\"password\":\"guess\"}"
    },
    "expect": {"rejected": "", "rate_limit_rules": ["per-ip", "nested-account-network"]}
  },
  {
    "name": "loading the sign-in page is not",
    "request": {"host": "www.example.com", "path": "/login"},
    "expect": {"rate_limit_rules": ["per-ip"]}
  }
]
```

**What it doesn't stop, and what to watch**

- The same as [One account from many addresses](#one-account-from-many-addresses).
- An app that also accepts the name in another field. Count by the field your app really reads, and add a rule for each one it accepts.

## Refuse sign-ins the edge can't read

The edge reads JSON and form bodies. An attacker can send the same sign-in as plain text or compressed, and if your app still understands it, a rule that counts by username never sees the name. Refuse those on the sign-in path.

**Rule** · Access rule, ID `sign-in-body-limit`

The edge holds each body it reads in memory, so give the path a small limit. The next rule refuses a larger sign-in with 403; without it, the edge answers 413. A rule that reads the body can't also set `body_limit`, so this is a rule of its own.

When:

```text
http.request.uri.path wildcard "/login" or http.request.uri.path wildcard "/login/"
```

Then:

```json
{"settings": {"body_limit": 16384}}
```

**Rule** · Access rule, ID `sign-in-unreadable`

When:

```text
http.request.method eq "POST" and (http.request.uri.path wildcard "/login" or http.request.uri.path wildcard "/login/") and http.request.body.state in {"oversize" "unparsed" "unsupported_encoding" "unsupported_charset"}
```

Then:

```json
{"settings": {"block": "block"}}
```

**Result**

| Who | Send | From | Network | Body | Answer |
|---|---|---|---|---|---|
| Plain text | 1 | new each time | AS64500 | `{"username":"ann","password":"guess"}`, sent as `text/plain` | 403 |
| Another character set | 1 | new each time | AS64500 | `{"username":"ann","password":"guess"}`, sent as `application/json; charset=utf-16` | 403 |
| Broken JSON | 1 | new each time | AS64500 | `{"username":"ann"` | 403 |
| Compressed | 1 | new each time | AS64500 | `{"username":"ann","password":"guess"}`, compressed with `gzip` | 403 |
| Larger than the body limit | 1 | new each time | AS64500 | `{"username":"ann","password":"guess"}`, padded with spaces to `20000` bytes | 403 |
| A normal sign-in | 1 | 198.51.100.7 | AS64501 | `{"username":"ann","password":"right"}` | 200 |

**Prove it** with this policy test:

```json
[
  {
    "name": "a plain text sign-in is refused",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/login",
      "headers": {"content-type": "text/plain"},
      "body": "{\"username\":\"ann\"}"
    },
    "expect": {"rejected": "blocked"}
  },
  {
    "name": "a JSON sign-in passes",
    "request": {
      "method": "POST",
      "host": "www.example.com",
      "path": "/login",
      "headers": {"content-type": "application/json"},
      "body": "{\"username\":\"ann\"}"
    },
    "expect": {"rejected": ""}
  }
]
```

**What it doesn't stop, and what to watch**

- A readable body without the field, or with a list in its place. `on_missing_key` decides those: `reject` refuses them, `fallback_ip` counts them by IP.
- A busy edge: when its memory for held bodies is full, a body counts as `oversize` and this rule refuses the sign-in.
