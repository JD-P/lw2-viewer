# lw2-viewer local security audit

Date: 2026-12-02
Revision: `a60d1e09ae6dad8993b8d694a44c7efc05508e98` (`work`)
Target: `/workspace/lw2-viewer`
Upstream compatibility review: `/workspace/ForumMagnum` revision `97094a95cf8318bfd6c009099b0f59908404562b`

## Scope and safety

This was a source review plus dynamic testing of an independent local instance. All viewer, mock-backend, SSRF-target, and proof traffic used loopback addresses (principally ports 4242, 4321, 4322, and 4323). The configured GreaterWrong, LessWrong, EA Forum, and Alignment Forum services were not contacted. Upstream URLs were temporarily replaced with loopback URLs before starting the application and restored afterward. `npm audit` contacted the npm package registry only.

Temporary servers, caches, logs, downloaded probe bodies, and temporary configuration changes were removed. The only remaining changes are the documented remediations and regression tests on the `security-audit` branch.

No CVE identifiers have been assigned to the application findings below. GW-01 through GW-03, GW-10 through GW-13, and the related ForumMagnum revision-field finding are credible CVE candidates and should be privately coordinated with the maintainers/CNA before public disclosure.

## Executive summary

| ID | Severity | Status | Finding |
|---|---:|---|---|
| GW-01 | Critical | Dynamically confirmed | Response-disclosing SSRF through the image proxy |
| GW-02 | High | Dynamically confirmed | Unauthenticated blind SSRF through push registration |
| GW-03 | High | Dynamically confirmed at sanitizer boundary | Unsafe HTML cleaning permits stored XSS |
| GW-10 | High | Fixed and regression-tested on this branch; baseline dynamically confirmed | Stored XSS through raw notification messages |
| GW-11 | High | Dynamically confirmed; upstream write path code-confirmed | Reflected and stored XSS through the RSS toolbar title |
| GW-12 | High | Renderer dynamically confirmed; upstream write path code-confirmed | Stored click-triggered XSS through `javascript:` link-post URLs |
| GW-13 | High | Fixed and regression-tested on this branch; baseline dynamically confirmed | Public disclosure of cached raw post editor source |
| GW-14 | Medium | Fixed and regression-tested on this branch; baseline dynamically confirmed | Cross-site cache poisoning through shared background refresh buffers |
| GW-15 | High/config-dependent | Fixed and regression-tested on this branch; baseline dynamically confirmed | Complete cache namespace collapse when sites share an LMDB path |
| FM-01 | High | Upstream co-finding; code and conversion behavior confirmed locally | Guest-readable revision derivatives bypass private `originalContents` filtering |
| GW-04 | High | Code-confirmed | Image proxy permits disk/thread/resource exhaustion |
| GW-05 | Medium | Dynamically confirmed, conditional delivery | Cookie-tossing XSS through theme cookies |
| GW-06 | Medium | Code-confirmed, OAuth configuration only | OAuth login CSRF due to missing state validation |
| GW-07 | Medium | Fixed and regression-tested on this branch; baseline dynamically confirmed | Authentication cookies lack `HttpOnly` and explicit `SameSite` |
| GW-08 | Varies | Dependency scan | 29 known npm advisories in production dependencies |
| GW-09 | Low/config-dependent | Code-confirmed | Proxy headers are trusted without a trusted-proxy boundary |

## Detailed findings

### GW-01: Response-disclosing SSRF through the image proxy

Severity: Critical; provisional CVSS 3.1: 9.1 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)
CWE: CWE-918 (Server-Side Request Forgery)

Attacker-influenced `<img src>` values are converted into dynamic image calls in `src/clean-html.lisp:953-973`. `src/images.lisp:95-99` performs an unrestricted `dex:get`; there is no scheme, hostname, resolved-address, port, or redirect validation. `src/images.lisp:121-125` writes the response under the public `www/proxy-assets/` document tree before validating that it is an image.

The output filename is a deterministic CityHash128 of the source URL. Even if ImageMagick rejects the body and no `cached-images` record is created, the downloaded file remains in the public document root and can be fetched through the static-file fallback.

Local proof:

1. A mock profile returned an HTML bio containing `<img src="http://127.0.0.1:4322/metadata-token.svg">`.
2. The independent viewer fetched that loopback URL.
3. The mock body was written under `www/proxy-assets/<predictable hash>`.
4. A request to the local viewer's proxy-asset URL returned `LOCAL-METADATA-TOKEN-7f3c`, including when image parsing failed.

Impact includes reading cloud metadata and other internal HTTP services, disclosing their response bodies, and potentially obtaining credentials available to the viewer host.

Recommended remediation:

- Disable proxying until fixed.
- Permit only `http`/`https`, resolve the hostname, and reject loopback, private, link-local, multicast, unspecified, and reserved IPv4/IPv6 addresses.
- Revalidate every redirect and defend against DNS rebinding.
- Enforce a streaming byte limit before and during download.
- Download outside the public document root, validate and decode safely, then atomically publish only successful images.
- Delete partial/failed files and use an unguessable identifier or an authorization-checked serving route.
- Add outbound firewall rules as defense in depth.

### GW-02: Unauthenticated blind SSRF through `/push/register`

Severity: High
CWE: CWE-918 and CWE-306 (Missing Authentication for Critical Function)

`lw2.lisp:1685-1699` accepts raw JSON, stores a caller-provided push endpoint, and immediately calls `send-notification`. Unlike normal component/page POST routes, it does not restrict the HTTP method, check CSRF, require a mapped logged-in user, or validate the endpoint. `src/web-push.lisp:77-87` performs an arbitrary POST to that endpoint.

The authentication context in `lw2.lisp:748-768` preserves any nonempty `lw2-auth-token` cookie as `*current-auth-token*` even when it is not mapped to a user. Therefore a caller does not need a real account; any string supplies a usable cache key.

Local proof:

- Sent JSON to the local viewer with `Cookie: lw2-auth-token=audit-arbitrary-token` and endpoint `http://127.0.0.1:4323/internal-audit-token`.
- The viewer returned HTTP 200.
- The loopback target received a POST to `/internal-audit-token` with a generated Web Push authorization header.

The response body is not directly returned, so this is blind SSRF. It can still reach internal HTTP services, perform actions exposed as bodyless POSTs, probe hosts/ports through timing and error differences, and consume server resources. Arbitrary token/origin values also create persistent subscription/cache entries and VAPID-header work.

Recommended remediation:

- Require POST, a valid CSRF token, and an authentication token that maps to the current user.
- Accept only public, routable HTTPS Web Push endpoints; apply the same resolved-address and redirect checks as GW-01.
- Bound endpoint length, subscription count per user, total entries, VAPID origin cache size, request concurrency, and timeouts.
- Do not perform an immediate network request until validation succeeds.

### GW-03: Unsafe `clean-html` permits stored XSS

Severity: High when an attacker can place HTML in a rendered backend field; provisional CVSS 3.1: 8.7 (`AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N`)
CWE: CWE-79 (Cross-Site Scripting)

`src/clean-html.lisp:847-1140` transforms HTML but has no tag/attribute allowlist. It removes `<script>` and `<style>` elements late in the traversal, but leaves event-handler attributes, SVG, iframe `srcdoc`, forms, and numerous other active constructs. The output is used for post, comment, tag, and user-bio HTML.

Direct local calls to the actual sanitizer produced:

```html
INPUT:  <p id='event-probe' onclick='alert(1)'>event</p>
OUTPUT: <p id="event-probe" onclick="alert(1)">event</p>

INPUT:  <svg id='svg-probe' onload='alert(4)'><circle></circle></svg>
OUTPUT: <svg id="svg-probe" onload="alert(4)"><circle></circle></svg>

INPUT:  <iframe id='frame-probe' srcdoc='<script>alert(5)</script>'></iframe>
OUTPUT: <iframe id="frame-probe" srcdoc="&lt;script&gt;alert(5)&lt;/script&gt;"></iframe>
```

HTML entity encoding inside `srcdoc` does not make it inert; the browser decodes the attribute before parsing the nested document. Image event attributes also survive the initial sanitizer, although the successful dynamic-image rendering path later retains only `alt` on the final `<img>`.

This is an account-impersonation primitive, not merely a cosmetic popup. The application emits no Content Security Policy, and `lw2-auth-token` is readable by JavaScript because it is not `HttpOnly` (GW-07). The backend adapters use that token as the authentication bearer for GraphQL queries and mutations (`src/backend.lisp:393-415`, `src/lw2-login.lisp:265-291`). Code running in the viewer origin could therefore copy the token for later off-browser use and act with the victim's backend permissions: create or edit posts/comments, send messages, vote, and request private account data. Even without copying the token, same-origin code can fetch inbox and conversation pages and submit authenticated actions from the victim's browser.

Exploitability requires attacker-controlled HTML to reach a backend `html-body`, tag description, or user bio. A follow-up review of the installed ForumMagnum revision found that its normal revision pipeline sanitizes non-admin HTML, escapes raw HTML in Markdown, removes event handlers and unsafe SVG attributes, rejects ordinary `srcdoc` iframes, and extracts its explicitly supported iframe widgets into sandboxed `allow-scripts` frames without `allow-same-origin`. Direct local calls confirmed that the sample event-handler, SVG, `javascript:` link, form, and unmarked `srcdoc` payloads do not survive ForumMagnum's current sanitizer. Thus an ordinary ForumMagnum author was not shown to reach GW-03 through those rich-text fields. The issue remains a dangerous viewer trust-boundary failure for alternate/older backends, legacy or imported data, unsanitized administrative HTML, and future upstream sanitizer regressions.

Recommended remediation:

- Replace transformation-based cleaning with a strict allowlist sanitizer.
- Drop all `on*` attributes, active/embedding tags (`svg`, `math`, `iframe`, `object`, `embed`, `link`, `meta`, `base`, and unsafe forms), and unknown tags/attributes.
- Allow only explicitly required URL-bearing attributes and only safe schemes (`http`, `https`, and narrowly justified relative/fragment URLs).
- Add regression tests using browser parsing, including mutation-XSS and `srcdoc` cases.
- Add a restrictive CSP without `unsafe-inline` after removing inline scripts/handlers from the application.

### GW-10: Stored XSS through raw notification messages

Severity: High; provisional CVSS 3.1: 8.7 (`AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N`)
CWE: CWE-79 (Cross-Site Scripting)

Remediation status: fixed on the `security-audit` branch. The fallback
notification renderer now applies `encode-entities` at the HTML output
boundary. `tests/security-hardening.lisp` verifies that an event-handler
payload is emitted as text and does not create an image element when reparsed.

This is a concrete ordinary-author delivery path that does not depend on bypassing ForumMagnum's HTML-body sanitizer. ForumMagnum permits members to choose arbitrary post-title text (`packages/lesswrong/lib/collections/posts/newSchema.ts:423-434`) and to apply unrestricted tags (`packages/lesswrong/lib/collections/tagRels/newSchema.ts:12-39`, `packages/lesswrong/lib/voting/tagRelVoteRules.tsx:103-120`). When a public post is newly tagged, ForumMagnum notifies subscribers (`packages/lesswrong/server/callbacks/tagCallbackFunctions.ts:176-199`). The legacy notification message is constructed by directly interpolating the tag name and post title:

```ts
return `New post tagged '${tag?.name}: ${post?.title}'`;
```

In the audited baseline, GreaterWrong resolves only `comment`, `post`, and
`message` notification document types to structured objects
(`lw2.lisp:1765-1790`). A `tagRel` notification remains the original
notification record. `write-index-items-to-html` then emits its `message` with
no entity encoding or HTML cleaning (`lw2.lisp:325-348`):

```lisp
(format out-stream "<p>~A</p>" (cdr (assoc :message x)))
```

Local composition proof, using the installed ForumMagnum and GreaterWrong functions only:

```text
Malicious post title:
<img src=x onerror="document.body.dataset.token=document.cookie">

ForumMagnum notification message:
New post tagged 'Security: <img src=x onerror="document.body.dataset.token=document.cookie">'

GreaterWrong rendered fragment:
<p>New post tagged 'Security: <img src=x onerror="document.body.dataset.token=document.cookie">'</p>
```

No production service was contacted. In a browser, the broken image automatically invokes `onerror` when a subscribed user visits their GreaterWrong inbox. Because `lw2-auth-token` and `session-token` are not `HttpOnly` (GW-07) and the site has no CSP, the payload can exfiltrate both. The attacker can then reuse the bearer token to post, comment, vote, send messages, enumerate the inbox/conversations, and read DMs with the victim's backend permissions.

The demonstrated trigger requires a public post whose author is not marked unreviewed, permission to apply an unrestricted tag, a victim subscribed to that tag, and the victim opening their GreaterWrong inbox. It does not require the victim to click the notification.

Recommended remediation:

- Entity-encode notification `message` as plain text. Do not render backend notification strings as trusted markup.
- Prefer structured notification rendering based on a fixed type plus separately encoded fields.
- Apply a strict CSP and mark authentication/session cookies `HttpOnly` as impact-reduction measures.
- Add a regression test covering HTML metacharacters in every notification-derived title, name, and label.

### GW-11: Reflected and stored XSS through the RSS toolbar title

Severity: High; provisional CVSS 3.1: 8.7 (`AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N`) for the stored user-name path
CWE: CWE-79 (Cross-Site Scripting)

`page-toolbar-to-html` writes `title` directly into a quoted HTML attribute without entity encoding (`lw2.lisp:881-905`):

```lisp
(format out-stream
        "<a class=\"rss\" ... title=\"~A RSS feed\" href=\"~A\">RSS</a>"
        title ...)
```

There are at least two attacker-controlled routes into this sink:

- `/search` incorporates the unauthenticated `q` parameter into `title` (`lw2.lisp:1895-1925`), producing reflected XSS.
- A user profile incorporates the backend `displayName` into `title` and enables the RSS toolbar by default (`lw2.lisp:1706-1815`), producing stored XSS when another user visits the profile.

The installed ForumMagnum revision permits every member to update `displayName`, explicitly documents that it may contain special characters, and applies only an optional/nonempty/uniqueness check—not HTML sanitization (`packages/lesswrong/lib/collections/users/newSchema.ts:99-100,499-517`; `packages/lesswrong/server/callbacks/userCallbackFunctions.tsx:264-294`). The UI being hidden does not prevent a member from using the GraphQL update mutation.

Local reflected proof used this search value:

```text
"><img src=x onerror=alert(document.domain)><!--
```

The independent local viewer returned HTTP 200 with this executable fragment:

```html
<a class="rss" ... title=""><img src=x onerror=alert(document.domain)><!-- - Search RSS feed" ...>RSS</a>
```

The profile path reaches the same sink with the stored display name. No production service was contacted. The payload runs automatically on page load because the intentionally broken image raises `onerror`. It can read and exfiltrate `lw2-auth-token`, then reuse that bearer token to post as the victim and access the victim's inbox/conversations with their backend permissions. CSRF behavior is irrelevant to both variants.

Recommended remediation:

- Replace raw `format` HTML construction with the HTML writer, or apply context-correct entity encoding to both attribute values.
- Treat every page title as untrusted, including search strings, display names, tag names, and future backend fields.
- Add response-level tests that parse the returned HTML for quote-breaking payloads.
- Mark authentication cookies `HttpOnly` and deploy a restrictive CSP as impact-reduction measures.

### GW-12: Stored click-triggered XSS through link-post URLs

Severity: High; provisional CVSS 3.1: 8.7 (`AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N`)
CWE: CWE-79 (Cross-Site Scripting) and CWE-20 (Improper Input Validation)

GreaterWrong renders a post's backend-controlled `url` in link-post anchors on both listing and body views (`src/data-viewers/post.lisp:165-177,220-227`). `presentable-link` trims the value and attempts internal-link conversion, but it does not enforce a scheme allowlist; a local direct call returned the input unchanged:

```text
PRESENTABLE=javascript:alert(document.cookie)
```

The relevant implementation is `src/links.lisp:15-16,202-211`. HTML entity encoding protects the attribute's syntax but does not make a `javascript:` URL safe. GreaterWrong emits no CSP that would block inline JavaScript.

ForumMagnum makes `Posts.url` createable and updateable by ordinary members and applies only `optional: true` validation (`packages/lesswrong/lib/collections/posts/newSchema.ts:391-403`). The create/update mutation performs no URL validation, and the repository's `validateUrl` helper is used for editor body links, not the post `url` field. Therefore an ordinary member can create or update a link post through GraphQL with a value such as `javascript:...`. When a GreaterWrong user clicks either rendered “Link post” link/icon, the JavaScript executes in the GreaterWrong origin.

This is stored XSS with one click of user interaction. It is independent of CSRF and of the rich-text sanitizer. As with GW-10/GW-11, the readable bearer cookie turns script execution into durable account impersonation and access to private conversations with the victim's privileges.

Recommended remediation:

- In GreaterWrong, allow only `http:` and `https:` for external link-post URLs (plus separately handled, narrowly defined relative URLs where required); render rejected values as text or omit the link.
- Add the same server-side URL policy to ForumMagnum's `Posts.url` mutation field. Client-side normalization is not a security boundary.
- Reject control characters, backslash-confused URLs, and dangerous/unknown schemes after parsing with a standards-conformant URL parser.
- Add regression tests for mixed-case, whitespace/control-character, entity-encoded, and percent-encoded `javascript:` variants.

### GW-13: Public disclosure of cached raw post editor source

Severity: High; provisional CVSS 3.1: 7.5 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`)
CWE: CWE-200 (Exposure of Sensitive Information) and CWE-862 (Missing Authorization)

Remediation status: fixed and regression-tested on the `security-audit` branch.

The audited baseline exposed `/edit-post?post-id=...` without a viewer-side authorization check (`lw2.lisp`, baseline lines 1385-1408). Its `markdown-source` helper checked a persistent LMDB entry keyed only by post ID before making any authenticated backend request (`src/backend.lisp`, baseline lines 1292-1331). Once an author opened or saved an edit form, a later guest or unrelated user requesting the same edit URL could receive the cached source without the backend being consulted.

Raw editor source is not equivalent to the public post body. It can include unpublished source, collaboration comments, and track-change markup which the public HTML deliberately removes. The local proof used an independent synthetic backend and separate authenticated/guest requests:

```text
author request: populated post-markdown-source for the target post
guest request:  returned source containing <ins>PRIVATE SUGGESTION</ins>
backend requests during guest retrieval: 0
```

The fix has three layers:

- `/edit-post` now rejects guests and unrelated users before requesting raw source, while retaining access for the primary author and listed coauthors (`lw2.lisp:1385-1408`).
- Editor-source storage uses new versioned database names and keys which include the authenticated user identity; guests have no source-cache key, so old globally keyed entries are unreachable (`src/backend.lisp:1307-1358`).
- Unauthenticated calls no longer query the backend's raw `contents.markdown` field and instead fall back to the already-public rendered body.

`tests/security-hardening.lisp` covers author/coauthor/outsider decisions and verifies that guest, owner, and unrelated-user cache keys cannot alias.

#### Related upstream issue FM-01

The installed ForumMagnum source contains an independent disclosure which made the GreaterWrong boundary especially dangerous. `Revision.originalContents` explicitly calls `getOriginalContents` because track-change suggestions can be private (`packages/lesswrong/lib/collections/revisions/newSchema.ts:195-225`). However, the guest-readable `markdown`, `agentMarkdown`, `agentMarkdownExcerpt`, and `ckEditorMarkup` sibling resolvers derive their output directly from the unfiltered parent object's `originalContents` (`newSchema.ts:238-275`). GraphQL field resolution therefore bypasses the privacy transform applied by the `originalContents` field resolver.

The public HTML conversion strips `<ins>` content and unwraps `<del>` content (`packages/lesswrong/server/editor/conversionUtils.ts:1008-1045`), while a local call to `dataToMarkdown` preserved the suggested text (`conversionUtils.ts:1115-1128`). No deployed ForumMagnum service was contacted.

GreaterWrong no longer exposes this through its edit route after the GW-13 fix. ForumMagnum itself should make every derived field call the same access-aware `getOriginalContents` helper, then add guest/author/collaborator tests containing rejected and accepted suggestions. That upstream source tree was reviewed but not modified by this GreaterWrong branch.

### GW-14: Cross-site cache poisoning through shared background refresh buffers

Severity: Medium
CWE: CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization) and CWE-345 (Insufficient Verification of Data Authenticity)

Remediation status: fixed and regression-tested on the `security-audit` branch.

`*background-cache-update-buffers*` is process-global. In the baseline, `ensure-cache-update-thread` identified an in-flight refresh using only a formatted database name and cache key. The backend/site identity was omitted. Two configured sites requesting the same logical key concurrently could therefore join one buffer even though their LMDB environments and upstream queries were different.

A local two-backend proof used separate LMDB paths and simultaneous requests for the same cache key:

```text
same-buffer=T
site-b-result=("SITE-A-DATA" ...)
site-a-result=("SITE-A-DATA" ...)
site-b-query-ran=NIL
```

The directly reviewed cached calls are anonymous/public, so this was confirmed as cross-site content-origin confusion and cache poisoning rather than a private-data leak. The result could still cause one configured forum's content to be served and persisted under another forum's cache namespace, with a narrow race window and a conspicuous wrong-site response.

The refresh key is now `(backend, database, cache-key)`, matching the already backend-scoped parsed-result cache (`src/backend.lisp:553-572`). The regression test verifies that otherwise identical refreshes for distinct backend objects cannot share a key.

### GW-15: Complete cache namespace collapse when sites share an LMDB path

Severity: High/config-dependent
CWE: CWE-668 (Exposure of Resource to Wrong Sphere) and CWE-653 (Improper Isolation or Compartmentalization)

Remediation status: fixed and regression-tested on the `security-audit` branch.

The example configuration advertises multiple `define-site` directives, but the baseline neither documented nor enforced a unique `:cache-db-path`. `get-current-environment` intentionally reused an LMDB environment whenever the configured path string matched. LMDB database names and keys have no backend or site namespace, so two different backends configured with one path shared every cache, including public content, user lookup data, bearer-token mappings, and raw editor source.

The local proof created two independent backend objects with the same temporary directory. The second backend read values inserted under the first backend's `auth-token-to-userid`, username, and Markdown-source keys, and both backends held the same environment object. This required no external traffic.

The fix canonicalizes every configured cache directory after it is created and aborts initialization if distinct backend instances resolve to the same physical path (`src/lmdb.lisp:108-152`). This catches relative/absolute aliases and symlink aliases, while still allowing two site aliases to deliberately share the exact same backend object. `config-example.lisp` now documents the invariant. Regression tests cover canonical-path collision rejection and the allowed same-backend alias case.

### GW-04: Image proxy resource exhaustion

Severity: High
CWE: CWE-400 (Uncontrolled Resource Consumption)

The 8 MiB check in `src/images.lisp:126-128` occurs only after `alexandria:copy-stream` has downloaded the complete response to disk. Each unique URI can create a background thread in `src/images.lisp:148-166`; the five-second rendering deadline does not terminate a still-running worker. Unique URLs can therefore accumulate concurrent downloads, disk files, threads, and subsequent ImageMagick work. Small compressed image bombs also reach ImageMagick with no pixel/dimension budget.

This was code-confirmed but an intentionally destructive stress test was not run.

Recommended remediation:

- Reject oversized `Content-Length` and enforce the same cap while streaming.
- Apply global bounded worker queues and per-origin/per-client rate limits.
- Cancel timed-out jobs and delete partial files.
- Enforce decoded pixel, frame, memory, CPU, and file-count limits in a sandboxed image decoder.

### GW-05: Theme-cookie attribute injection (cookie-tossing XSS)

Severity: Medium; delivery is environment-dependent
CWE: CWE-79

`lw2.lisp:618-622` inserts the `theme` and `dark-mode` cookie values directly into the quoted `<body class>` attribute. Hunchentoot does not URL-decode or sanitize incoming cookie values.

Local proof header:

```http
Cookie: theme=x" onmouseover="alert(13)" data-x="
```

Observed local response fragment:

```html
<body class="theme-x" onmouseover="alert(13)" data-x="">
```

A normal cross-origin site cannot set this host-only cookie directly. The practical attack is cookie tossing from a controlled/compromised sibling subdomain able to set a parent-domain cookie, or another cookie-injection primitive. Risk is higher on deployments using the shared `site-domain`/`document.domain` feature.

Recommended remediation: map cookie values through a fixed theme/mode allowlist and HTML-attribute encode every output value. Ignore and expire invalid values.

### GW-06: OAuth login CSRF / account confusion

Severity: Medium; applies to `backend-oauth2.0-login` (not the default password-login configuration)
CWE: CWE-352

`lw2.lisp:2053-2062` uses the user-controlled return path itself as OAuth `state`. It is neither random nor bound to the browser session. `lw2.lisp:2064-2093` accepts any callback `code`/`state` and never compares state with a session value.

An attacker can begin authorization for their own identity, capture the callback code before use, and cause a victim to visit the viewer callback URL. The viewer exchanges the attacker's code and logs the victim's browser into the attacker's account. Victim actions or private material subsequently entered into what they believe is their own account can become visible to the attacker.

Recommended remediation: generate a cryptographically random, single-use state value; store its hash, intended local return path, creation time, and provider in the server-side session; verify and consume it before exchanging the code. Consider nonce and PKCE as additional defense.

### GW-07: Authentication cookies lack `HttpOnly` and explicit `SameSite`

Severity: Medium as an exploit amplifier
CWE: CWE-1004

Remediation status: fixed on the `security-audit` branch. The shared cookie
wrapper now emits explicit `SameSite=Lax` for every server-set cookie and
`HttpOnly` for `lw2-auth-token`, `lw2-status`, `session-token`, and
`flood-auth`. Preference and push-option cookies remain JavaScript-readable.
`tests/security-hardening.lisp` verifies the actual serialized cookie headers.

In the audited baseline, the shared wrapper at `lw2.lisp:708-709` passes only
`value`, `path`, `max-age`, and conditional `Secure`. Hunchentoot 1.3.1
defaults both `http-only` and `same-site` to NIL. This wrapper sets
`lw2-auth-token`, `session-token`, and status/preference cookies.

Local `/login` response:

```http
Set-Cookie: session-token=<redacted>; Max-Age=2147483647; Path=/
```

The authentication bearer token is consequently readable by any same-origin XSS, increasing persistence and off-browser reuse. Modern browsers commonly default an omitted SameSite value to Lax, but this is implicit and inconsistent with older clients.

Recommended remediation: set `HttpOnly`, `Secure`, and explicit `SameSite=Lax` (or Strict where compatible) on authentication and session cookies. Separate preference-cookie options from security-cookie options. Rotate bearer/session tokens after login and security-sensitive transitions.

### GW-08: Known vulnerable npm dependency tree

`npm audit --omit=dev --json` reported 29 production-tree advisories: 4 critical, 15 high, and 10 moderate. Exact direct versions include:

- `mathjax-node` 2.1.1 / `mathjax` 2.7.9: MathJax ReDoS (`GHSA-v638-q856-grg8`). The viewer invokes this parser from `src/clean-html.lisp:233-257` for Codecogs-style image URLs, making availability impact plausibly reachable when attacker-controlled HTML reaches the cleaner.
- `showdown` 1.9.1: ReDoS and two XSS advisories (`GHSA-rmmh-p597-ppvv`, `GHSA-cr32-g25g-vxjj`, `GHSA-22g5-r2x5-97cx`). This is used by the optional Arbital renderer and its output is passed into the already unsafe cleaner.
- `web-push` 3.4.5 pulls vulnerable `jws` 4.0.0 and `minimist` 1.2.5. The reported JWS signature-verification flaw does not appear directly reachable because lw2-viewer uses Web Push signing, not verification; do not equate npm's aggregate severity with demonstrated application impact.
- The old MathJax/Showdown tree also contains vulnerable `jsdom`, `request`, `form-data`, `ws`, `qs`, `tough-cookie`, and related packages.

Recommended remediation: replace the abandoned MathJax 2/`mathjax-node` and Showdown stack, update `web-push`, regenerate the lockfile, run tests, and repeat the audit. Triage every advisory by the actual invoked code path.

### GW-09: Unbounded trust in forwarding headers

Severity: Low/config-dependent

`src/response.lisp:9-13` and `lw2.lisp:1079-1081` prefer `X-Forwarded-Host` from any client when selecting the configured site. Login DNSBL and backend forwarding use Hunchentoot's `real-remote-addr`, which likewise trusts `X-Forwarded-For`. If the viewer is directly reachable or a reverse proxy appends rather than replaces these headers, clients can select another configured virtual host and spoof the address used by DNSBL/backend logic.

Recommended remediation: strip forwarding headers at the edge and accept them only from an explicit trusted-proxy address range; otherwise use the socket peer and actual Host header.

## Additional low-priority observations

- `view-ignore-user` redirects to an unchecked `return` value after a valid CSRF check (`lw2.lisp:1470-1483`), allowing an authenticated open redirect when a valid token is supplied.
- `/misc-pages/` passes `hunchentoot:request-pathname` to `probe-file` and `with-input-from-file` without an explicit document-root check (`lw2.lisp:2198-2205`). Local `..`, percent-encoded dot, encoded-slash, and double-slash probes did not disclose a file: Hunchentoot returned NIL for the unsafe pathname forms or the resulting absolute `/misc-pages/...` path did not resolve. This should still be rewritten around a fixed root and canonical containment check rather than relying on parser behavior.
- Private-data routes rely entirely on backend authorization. The viewer accepts any requested user for `show=drafts`, `show=conversations`, and `show=inbox` and forwards the current token (`lw2.lisp:1706-1794`); `/conversation?id=...` likewise forwards any conversation ID (`lw2.lisp:1870-1878`). The UI hides those tabs on another user's profile, but the handlers do not enforce `own-user-page`. This is a defense-in-depth authorization gap, not a demonstrated DM disclosure: a conforming backend should reject a token that does not own the requested drafts, notifications, or conversation. Add viewer-side ownership checks and tests, while retaining mandatory backend checks.
- The application emits no site-wide CSP, frame-ancestor policy, referrer policy, or general `X-Content-Type-Options`; this materially worsens XSS impact.
- `document.domain` is enabled and `Origin-Agent-Cluster` disabled for sites configured with `site-domain`, weakening sibling-origin isolation.

## Negative results / controls that worked

- Conversation `to` and `subject` query values were HTML-attribute escaped by the template engine in a local response.
- Normal page/component state-changing routes receive CSRF checks from `make-binding-form`; `/push/register` is the notable direct-handler exception.
- Authenticated post/user responses bypass the shared anonymous HTTP response caches. The separate raw editor-source cache was the exception documented in GW-13.
- ForumMagnum's conversation, message, notification, draft, and mutation access filters rejected cross-user access in the reviewed paths. No direct-message read, posting-as-another-user, or account-impersonation IDOR was demonstrated. GreaterWrong's profile and conversation handlers should still add viewer-side ownership checks as defense in depth rather than depending exclusively on backend enforcement.
- The additional pass over hand-built HTML did not identify a new independently exploitable sink beyond GW-10 through GW-12 and the already documented sanitizer/cookie paths. Context-specific encoding remains inconsistent and should continue to be migrated to structured HTML construction.
- No command-injection path was found in image subprocess argument construction; filenames passed to ImageMagick are hash-derived rather than attacker-selected shell strings.
- No production-site or production-backend test was performed.

## Recommended response order

1. Temporarily disable image proxying and `/push/register`, or block their egress at the host firewall.
2. Fix GW-01/GW-02 validation and GW-04 resource limits; add loopback/private-network regression tests.
3. Fix GW-10/GW-11/GW-12 by encoding notification and toolbar text and enforcing a safe link-post URL scheme policy; then rotate potentially exposed authentication tokens.
4. Replace `clean-html` with a strict allowlist sanitizer and deploy CSP.
5. Fix OAuth state validation and security-cookie attributes.
6. Deploy GW-13 through GW-15, verify that every configured backend has a unique cache path, and coordinate FM-01 with the ForumMagnum maintainers.
7. Upgrade and retest the JavaScript dependency tree.
8. Coordinate private disclosure and request CVE assignment for the confirmed, affected release range.
