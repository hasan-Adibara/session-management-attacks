# Session management: the invalidation matrix and the two-session method

Session handling is where frameworks mislead developers most effectively. The defaults look safe, the documentation implies the right behavior, and the actual behavior is that logout does not destroy the server-side session, password change leaves refresh tokens alive, and the cookie prefix promises more than the configuration delivers. Session bugs are also the cheapest path from a minor primitive to a persistent compromise -- one captured token plus one invalidation gap is an account takeover with no exploit chain -- which is why I consider this the highest-yield single hour of most web engagements.

The method that finds the failures is relational, and that is where most testing goes wrong before it starts: you cannot discover an invalidation gap from inside a single session, because the bug only exists in the relationship between two sessions and one transition.

## The two-session method

Set up attacker A and victim B as real browser sessions against your test accounts, and body-diff every response across every state transition. The method matters because session bugs are relational: a session that looks fine from one browser is revealed as invalidatable, fixable, or reusable only when compared against a second. Practically: capture every `Set-Cookie` across login, logout, password change, email change, MFA enrollment, and admin force-logout; then from session A, replay B's pre-transition token after each transition and record whether the application still honors it. The resulting grid -- token state by transition by honored-or-not -- is the finding set.

I have never run this matrix on an application above trivial scale without finding at least one gap, and on enterprise estates the average is closer to three. Two implementation details decide how clean the grid reads. First, record the session-store key alongside each token (JSESSIONID value, ASP.NET session cookie, Rails `_session_id`) so you can tell "server kept the session" apart from "client kept the cookie" -- they produce identical symptoms from one browser and different fixes. Second, run every replay twice with a small delay; a few frameworks lazy-invalidate on the next request, and a single immediate replay misses them. Single-session testing cannot produce this grid, which is why it cannot find this class.

## The invalidation matrix, transition by transition

Logout is the classic: if the client deletes the cookie but the server keeps the session, one replay of the captured token proves the token outlives the session, and any prior capture (log file, Referer leak, XSS) becomes permanent access. Password change is the transition that converts severity: if old sessions survive a password change -- and especially if the change does not require the current password -- a cookie thief keeps access after the victim rotates credentials, turning a session-theft Low into persistent-compromise High. Email change and MFA change get their own rows for the same reason: the victim's remediation actions must invalidate the attacker, or the compromise is unfixable by the user.

Refresh tokens are the modern gap: the access token dies, the refresh token lives, and mobile or SPA sessions keep flowing. Check for rotation-on-use and reuse detection -- if a refresh token can be used twice, theft is undetectable; if rotation happens but old tokens still work, rotation is theater. Admin force-logout completes the matrix, because it is the operator's remediation tool, and an operator tool that does not work during an incident is its own finding. The pattern I keep seeing: applications invalidate the *current* session on every transition and nothing else, because `session.invalidate()` operates on the request, and "all sessions for user 4812" requires a session store the application was never given.

```
# the two-session replay, condensed to its essential shape
# 1. victim B logs in; capture token T1 from B's session
# 2. B changes password; note new Set-Cookie T2
# 3. attacker A replays T1:
curl -s -H "Cookie: session=T1" https://target/api/me
# 200 with B's account data = invalidation gap = High, not Low
```

## Fixation: two requests, one answer

Fixation is the relational bug only the two-session method catches. If the application issues or accepts a session identifier before authentication and keeps it after, an attacker who plants the identifier -- via a subdomain cookie, a crafted link, a shared kiosk -- becomes the authenticated user of their own known session. If the value survives the transition, fixation is structurally possible, and the planted-identifier scenario decides the severity:

```
# fixation check, two requests, one answer
curl -s -D - -o /dev/null https://target/login | grep -i set-cookie   # pre-auth ID
curl -s -D - -o /dev/null -X POST https://target/login \
     -d "u=testacct&p=<pw>" -b "session=<pre-auth-id>" | grep -i set-cookie
# identical post-auth ID = fixation structurally possible
```

Entropy is checkable too: collect a few hundred tokens and look at structure -- timestamps, sequential components, encrypted-but-decryptable formats, or UUIDv1 whose node field leaks the MAC.

## Cookie mechanics and the perimeter that `Domain` moves

Cookie attributes close the mechanical layer: `Secure` must be present on anything that authenticates, `HttpOnly` decides whether XSS directly steals the token, `SameSite` decides the CSRF surface, and the `__Host-` prefix is a promise that falls apart if the cookie is also set on a subdomain without it. `Domain` scope is the underrated one: a session cookie scoped to the bare domain (`Domain=corp.com`) makes every subdomain part of the session perimeter, which connects session security directly to the subdomain-takeover and sibling-XSS risk models -- one dangling CNAME and the session edge moves to infrastructure you do not control.

## JWT as session: the revocation problem

Where sessions are JWTs, the class changes shape. The signature proves issuance, not currency: until `exp`, the token is valid wherever it is accepted, and revocation requires a denylist the application must actually check. Test the gap: capture a token, log out, change the password, force-logout all sessions, and replay. If the token still authenticates, what exactly did logout do?

Then the mechanism details: which claims the server validates (`exp` and `nbf` enforced, `aud` and `iss` checked, `jti` used for denylists), where the key comes from, and whether the token is accepted from a cookie (which brings SameSite and exfiltration mechanics back into scope) versus an Authorization header. JWT sessions are not wrong; they are wrong when teams treat statelessness as a feature for authentication tokens, because authentication is exactly the thing that needs state -- the state of "this credential was revoked". The pragmatic middle ground most mature platforms land on is short-lived access tokens plus server-tracked refresh tokens, which gives you a revocation point that actually exists.

## What each finding says about the perimeter

Every finding in this class is a statement about where the authentication decision actually lives. A session that survives credential rotation means the edge is the token, not the account. A cookie scoped to the bare domain means the edge is the site, not the origin. A refresh token without reuse detection means the edge is the first theft, not the latest. Defenders who get this right design for the compromised session: short server-side lifetimes, invalidation on every identity-relevant transition, rotation on refresh with reuse alarms, and session binding to at least a coarse client fingerprint where the product allows.

What remains observable when the attack succeeds is the wrong session doing the right user's work:

| Signal | Telemetry | Meaning | Noise |
|---|---|---|---|
| Token replay post password change | app log, session store diff | invalidation gap confirmed | none |
| Same session ID pre/post login | app log, `Set-Cookie` history | fixation | none |
| Refresh reuse with divergent IPs | token/refresh logs, `jti` reuse | token theft, live | very low |
| Sessions valid after force-logout-all | admin action log vs session store | operator tool broken | none |
| Cookie set on bare domain from subdomain | response headers on subdomains | perimeter expansion | low |

A story that repeats: a SaaS client told me their sessions were safe because "the framework handles invalidation" -- the framework handles the *cookie*, and the session store was an external Redis whose TTL was thirty days and whose key nothing ever deleted. The replay worked eleven days after password rotation. The session store, not the framework, is where invalidation actually lives, and asking "where is the store and what deletes keys from it" finds the whole class faster than any payload list.

**A session is a suspended authentication decision, and every mechanism question -- logout, rotation, revocation -- is really one question: when does the application reconsider?**

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
