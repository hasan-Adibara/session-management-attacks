# Session management: the invalidation matrix and the two-session method

Session handling is where frameworks mislead developers most effectively. The defaults look safe, the documentation implies the right behavior, and the actual behavior is that logout does not destroy the server-side session, password change leaves refresh tokens alive, and the cookie prefix promises more than the configuration delivers. Session bugs are also the cheapest path from a minor primitive to a persistent compromise -- one captured token plus one invalidation gap is an account takeover with no exploit chain -- which is why I consider this the highest-yield single hour of most web engagements.

The concept I use to organize the whole class is credential half-life, applied to sessions. Every session token has a decay schedule set entirely by the application's invalidation behavior: some die at logout (short half-life), some survive logout but die at password change (medium), and some survive every transition the user controls (long -- the stolen-cookie half-life is then set only by expiry, which is thirty days on too many Redis-backed estates). The attacker's economics are a function of that half-life: a capture primitive (XSS, log leak, Referer, network position) plus a half-life is a compromise duration. Session testing is therefore the measurement of half-lives across transitions, and the invalidation matrix below is a table of measured decay rates. The method that finds the failures is relational, and that is where most testing goes wrong before it starts: you cannot discover an invalidation gap from inside a single session, because the bug only exists in the relationship between two sessions and one transition.## The two-session method

Set up attacker A and victim B as real browser sessions against your test accounts, and body-diff every response across every state transition. The method matters because session bugs are relational: a session that looks fine from one browser is revealed as invalidatable, fixable, or reusable only when compared against a second. Capture every `Set-Cookie` across login, logout, password change, email change, MFA enrollment, and admin force-logout; then from session A, replay B's pre-transition token after each transition and record whether the application still honors it. The resulting grid -- token state by transition by honored-or-not -- is the finding set.

I have never run this matrix on an application above trivial scale without finding at least one gap, and on enterprise estates the average is closer to three. Two implementation details decide how clean the grid reads. First, record the session-store key alongside each token (JSESSIONID value, ASP.NET session cookie, Rails `_session_id`) so you can tell "server kept the session" apart from "client kept the cookie" -- they produce identical symptoms from one browser and different fixes. Second, run every replay twice with a small delay; a few frameworks lazy-invalidate on the next request, and a single immediate replay misses them.

## The operator decision path

The first fork is where to begin on a new target. The tempting option is the entropy check -- collect tokens, look for structure. Wrong turn, and the reason is base-rate: session-token entropy has been fixed at the platform layer for a decade; UUIDv4-style tokens and framework RNGs are fine, and the check that pays is the transition matrix, which needs the two sessions you have not set up yet. The right move is setting up A and B before the first probe, because every hour of single-session testing produces findings the matrix would have found faster and more defensibly.

The second fork comes mid-matrix when a replay succeeds. The tempting option is to escalate the replay immediately to a full account-takeover demonstration. Wrong turn on production, for a bookkeeping reason: every state change you induce on B is a change to a real test tenant that the client's other systems may react to. The right move is read-only proof first: the `/api/me` or profile render showing B's identity from A's replay is complete evidence of the bypass, and the state-changing demonstration happens once, on the client's timing, with the specific action agreed. The severity of an invalidation gap does not depend on how much you did with it.

The third fork is the refresh-token discovery. You find a refresh endpoint and the access token dies correctly on logout. The tempting option is to mark session handling sound and close the area. Wrong turn, because the refresh token is the session's real half-life: an access token with fifteen minutes of life and a refresh token with thirty days of no-rotation life is a thirty-day compromise wearing a fifteen-minute costume. The right move is carrying the matrix one layer deeper than the token in front of you -- access token, refresh token, remember-me cookie, SSO session at the IdP -- because each layer has its own decay schedule and the effective half-life is the longest one.

## The invalidation matrix, transition by transition

Logout is the classic: if the client deletes the cookie but the server keeps the session, one replay of the captured token proves the token outlives the session. Password change is the transition that converts severity: if old sessions survive a password change -- and especially if the change does not require the current password -- a cookie thief keeps access after the victim rotates credentials, turning a session-theft Low into persistent-compromise High. Email change and MFA change get their own rows for the same reason: the victim's remediation actions must invalidate the attacker, or the compromise is unfixable by the user. Refresh tokens are the modern gap: the access token dies, the refresh token lives, and mobile or SPA sessions keep flowing. Check for rotation-on-use and reuse detection -- if a refresh token can be used twice, theft is undetectable; if rotation happens but old tokens still work, rotation is theater. Admin force-logout completes the matrix, because it is the operator's remediation tool, and an operator tool that does not work during an incident is its own finding. The pattern I keep seeing: applications invalidate the *current* session on every transition and nothing else, because `session.invalidate()` operates on the request, and "all sessions for user 4812" requires a session store the application was never given.

```
# the two-session replay, condensed to its essential shape
# 1. victim B logs in; capture token T1 from B's session
# 2. B changes password; note new Set-Cookie T2
# 3. attacker A replays T1:
curl -s -H "Cookie: session=T1" https://target/api/me
# 200 with B's account data = invalidation gap = High, not Low
```

## Fixation: two requests, one answer

Fixation is the relational bug only the two-session method catches. If the application issues or accepts a session identifier before authentication and keeps it after, an attacker who plants the identifier -- via a subdomain cookie, a crafted link, a shared kiosk -- becomes the authenticated user of their own known session. If the value survives the transition, fixation is structurally possible, and the planted-identifier scenario decides the severity:```
# fixation check, two requests, one answer
curl -s -D - -o /dev/null https://target/login | grep -i set-cookie   # pre-auth ID
curl -s -D - -o /dev/null -X POST https://target/login \
     -d "u=testacct&p=<pw>" -b "session=<pre-auth-id>" | grep -i set-cookie
# identical post-auth ID = fixation structurally possible
```

Entropy is checkable too, but size it honestly before scheduling it: a well-configured framework session ID carries 128 bits or more, and even a compromised RNG yielding 60 effective bits means 2^60 guesses -- at a generous 10,000 guesses per second against a rate-limited endpoint that is about 36 million years, which is why entropy findings on modern stacks are almost always non-findings. Collect a few hundred tokens and look at structure anyway: timestamps, sequential components, or UUIDv1 whose node field leaks the MAC.

## Cookie mechanics and the perimeter that `Domain` moves

Cookie attributes close the mechanical layer: `Secure` must be present on anything that authenticates, `HttpOnly` decides whether XSS directly steals the token, `SameSite` decides the CSRF surface, and the `__Host-` prefix is a promise that falls apart if the cookie is also set on a subdomain without it. `Domain` scope is the underrated one: a session cookie scoped to the bare domain (`Domain=corp.com`) makes every subdomain part of the session perimeter -- one dangling CNAME and the session edge moves to infrastructure you do not control.

## JWT as session: the revocation problem

Where sessions are JWTs, the class changes shape. The signature proves issuance, not currency: until `exp`, the token is valid wherever it is accepted, and revocation requires a denylist the application must actually check. Test the gap: capture a token, log out, change the password, force-logout all sessions, and replay. If the token still authenticates, what exactly did logout do?

Then the mechanism details: which claims the server validates (`exp` and `nbf` enforced, `aud` and `iss` checked, `jti` used for denylists), where the key comes from, and whether the token is accepted from a cookie versus an Authorization header. JWT sessions are not wrong; they are wrong when teams treat statelessness as a feature for authentication tokens, because authentication is exactly the thing that needs state -- the state of "this credential was revoked". The pragmatic middle ground most mature platforms land on is short-lived access tokens plus server-tracked refresh tokens, which gives you a revocation point that actually exists. The lifetime arithmetic makes the trade concrete: a 15-minute access token's worst-case stolen-token exposure is 15 minutes per theft; a 24-hour token with no revocation is 24 hours per theft, forever, per stolen token.

## Opsec and cost accounting

The matrix itself -- a few hundred requests of normal-looking traffic -- draws nothing. The costs sit in the state transitions: every password change on a test account may trigger notification emails worth warning about, every MFA enrollment change writes a security event the client's identity team reviews, and the force-logout-all test lands in the client's own admin audit log with your account's name on it. My accounting: a pre-agreed test-account list with the client's identity team CC'd on the transition schedule, every administrative action logged with timestamps, and all transitions performed inside the client's stated maintenance windows. The loudest single step is the force-logout-all verification during a live period, which logs out real sessions if test data shares a tenant with production users. On multi-tenant SaaS, confirm tenant isolation of your test account before the first transition; I once invalidated a shared tenant's sessions with a force-logout test and spent the rest of the afternoon helping the client's support desk explain the wave of re-logins.

## Failure modes and how they lie to you

The first failure is the lazy invalidation false negative. Your immediate replay of the old token returns 401, you record "invalidation works," and two minutes later the token works again -- the framework invalidated on a lazy sweep, or the session store's propagation lag served the old session from another node. How you notice: the second replay, which is why the matrix runs every replay twice. Right recovery is the delayed second replay plus a third from a different connection.

The second failure is the cookie that lies about the store. The server invalidated the session, the application still honors the request -- because the authorization token is a separate bearer stored in localStorage, and you spent the matrix on a cookie that had not carried authentication for two sprints. How you notice: the request works with cookies stripped in devtools. Wrong recovery is reporting the cookie layer. Right recovery is identifying the actual credential carrier first -- the same discipline as CSRF -- and running the matrix against every carrier: session cookie, bearer token, refresh token, API key.

The third failure is the force-logout that appears broken but is scoped. Your replay after admin force-logout succeeds -- but the force-logout invalidated web sessions while the mobile refresh-token grants survived by design. How you notice: the surviving replay is a bearer token, not the web cookie. Wrong recovery is reporting "force logout does not work," which the platform team can refute with a schema diagram. Right recovery is reporting exactly which session families survived, because that granularity is both accurate and -- usually -- the actual finding.

## What each finding says about the perimeter

Every finding in this class is a statement about where the authentication decision actually lives. A session that survives credential rotation means the edge is the token, not the account. A cookie scoped to the bare domain means the edge is the site, not the origin. A refresh token without reuse detection means the edge is the first theft, not the latest. Defenders who get this right design for the compromised session: short server-side lifetimes, invalidation on every identity-relevant transition, rotation on refresh with reuse alarms.

What remains observable when the attack succeeds is the wrong session doing the right user's work:

| Signal | Telemetry | Meaning | Noise |
|---|---|---|---|
| Token replay post password change | app log, session store diff | invalidation gap confirmed | none |
| Same session ID pre/post login | app log, `Set-Cookie` history | fixation | none |
| Refresh reuse with divergent IPs | token/refresh logs, `jti` reuse | token theft, live | very low |
| Sessions valid after force-logout-all | admin action log vs session store | operator tool broken | none |
| Cookie set on bare domain from subdomain | response headers on subdomains | perimeter expansion | low |

A story that repeats: a SaaS client told me their sessions were safe because "the framework handles invalidation" -- the framework handles the *cookie*, and the session store was an external Redis whose TTL was thirty days and whose key nothing ever deleted. The replay worked eleven days after password rotation. Asking "where is the store and what deletes keys from it" finds the whole class faster than any payload list.

**A session is a suspended authentication decision, and every mechanism question -- logout, rotation, revocation -- is really one question: when does the application reconsider?**

## The dialectic: the strongest defense is phishing-resistant binding plus server-side session authority -- and shared infrastructure keeps undoing it

The technical answer to every attack in this file is binding the session to the client (device-bound tokens, WebAuthn-originated sessions) and keeping authority server-side (revocable, per-request validated, short-lived refresh). What undoes it is shared infrastructure: the SSO that serves five applications but can only express one session policy; the load balancer that pins sticky sessions so revocation lags; the partner integration that requires a legacy cookie contract. Every one of these is a decision made for operational convenience that re-widens the perimeter this file measured. The attacker does not need to defeat the strong design; they need to find the application still on the shared legacy contract, which is why the review of session management is really a review of the exception list. The uncomfortable residue: perfect binding is achievable and rarely achieved, and the gap between policy and deployment is exactly the refresh-token theft window this file's trace walks through.

## End-to-end trace: one stolen refresh token from theft to detection failure

Follow the token and every control that should have stopped it. (1) Theft -- an infostealer on the user's endpoint lifts the refresh token from a mis-stored cookie; HttpOnly would not have saved a token the malware's browser context holds. (2) First use -- the attacker's client presents the refresh token from a different AS, different UA, different geography; the server's reuse-rotation logic should flag the divergence, and here it does: the token rotates, the attacker gets a fresh pair, and the user's next legitimate refresh fails with a mismatch that nobody surfaces as an alert -- rotation without telemetry is detection theater. (3) Persistence -- the attacker now holds a live session pair; the session is not device-bound, so the platform has no ground truth distinguishing thief from owner. The failure was never cryptography; it was an unwatched signal and an unbound token.

## Actor tiers on the same weakness

A commodity infostealer operator harvests thousands of session cookies at scale and sells working ones by the lot; fresh-token telemetry catches the resale wave. A targeted adversary steals one token for one named person and moves slowly inside the legitimate session's behavioral envelope; only divergent-context checks and per-action authorization meet them. A patient intrusion set does not steal the token at all -- they enroll their own OAuth grant or MFA device while the user watches an approval fatigue prompt, converting session theft into consent theft, which survives token rotation entirely.

## Detection artifact: refresh-token reuse from divergent contexts

```text
# detection_rule: refresh-token divergent-context alert
# intent: catch token theft at its first refresh, not its last action
DATA:      refresh endpoint logs: token family ID, client AS/UA/IP, geo,
           result (rotated/denied)
MODEL-A:   successful refresh with new client fingerprint and new geo
           within one rotation window of a prior successful refresh
           -> P2 (rotate-on-theft working; page for containment)
MODEL-B:   denied refresh followed by successful refresh from another
           context -> P1 (reuse attempt then success; active theft)
MODEL-C:   token family with >N active grants/sessions across contexts
           -> P3 (session sprawl; enforce session limit)
SUPPRESS:  documented corporate egress ranges; mobile carrier IP churn
TUNE:      monthly against helpdesk "logged me out" tickets, which are
           the user-visible face of MODEL-A
```

MODEL-B is the crown signal: a denied reuse followed by a success elsewhere means the attacker lost a race somewhere else and won this one.

## What I would hunt next

Two threads. First: rotation-failure telemetry as a standard -- every framework implements rotation; almost none alert on its failure mode, and a survey of major frameworks' default behavior would produce a patch list for the industry's quietest ATO enabler.

## Proof of concept

`v5-poc/session-management-attacks-poc.py` is the measurement half of the two-session method: it sizes collected session tokens (per-character entropy and sample-space bits), flags structure that beats entropy math (UUIDv1 node field, sequential counters), and audits Set-Cookie headers for the attribute promises -- Secure, HttpOnly, SameSite, bare-domain scope, and the `__Host-` prefix broken by a Domain attribute. It never authenticates or touches a third party; the replay grid stays a manual two-browser discipline.

```
$ python session-management-attacks-poc.py
token uuid4-sample: len=36  per-char=3.86 bits  sample-space~139 bits
  structure: UUIDv4 pattern: ~122 random bits, platform RNG fine -- no finding
token sequential-sample: len=5  per-char=1.92 bits  sample-space~10 bits
  structure: purely numeric: treat as sequential until proven wrong -- flag
cookie __Host-sid: __Host-sid=abc123; Domain=corp.com; Path=/; Secure
  - __Host- prefix with Domain= set: promise broken
  - cookie scoped to bare domain: one dangling CNAME moves the session edge
  - missing HttpOnly (XSS reads the token directly)
cookie session=feedface; Domain=app.corp.com; ...; SameSite=Lax
  - clean
```

`--selftest` asserts the verdicts (UUIDv4 clean, sequential flagged, three of four fixture headers flagged), so the auditor's own judgment is checked every run.

## The lab

`v5-lab/session-management-attacks-lab.yml` stands up a deliberately sloppy session app you own end to end -- cookie without Secure, HttpOnly, or SameSite, scoped to the bare domain, logout that keeps the server session -- plus an auditor container. Capture its headers with curl, run the audit service, and every attribute finding in the matrix appears against an app where the findings cost nothing.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
