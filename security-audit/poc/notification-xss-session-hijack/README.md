# GreaterWrong notification-XSS session-hijack proof

This is a local-only demonstration of the account-impact chain described in
[`../../REPORT.md`](../../REPORT.md), specifically GW-10 in the audited
vulnerable revision `a60d1e09ae6dad8993b8d694a44c7efc05508e98`. It is **not**
a direct-message-title exploit: the injection point is a raw `tagRel`
notification constructed from a public post title. Direct-message access is
the demonstrated consequence of stealing the victim's bearer token.

It proves, using the real `lw2-viewer` source and a synthetic ForumMagnum-like
backend notification, that:

1. attacker-controlled markup executes in the GreaterWrong origin;
2. GreaterWrong's JavaScript-readable `lw2-auth-token` can be extracted;
3. GreaterWrong forwards the replayed value to its backend as `loginToken`;
4. that token is sufficient to retrieve a protected private conversation.

The mock supplies the database/GraphQL transport, but the script first verifies
that its message construction still exactly matches the installed ForumMagnum
template in `packages/lesswrong/lib/notificationDataHelpers.tsx`. It also
checks that the audited GreaterWrong raw-message sink is still present. On the
vulnerable baseline, the victim then visits the real GreaterWrong inbox route,
where that message is rendered without encoding. On the hardened
`security-audit` branch, that source guard intentionally stops the PoC before
the viewer is started.

## Safety properties

- The viewer, mock backend, collection endpoint, and browser use only
  `localhost` or `127.0.0.1`.
- Browser requests to every non-loopback hostname are aborted.
- The script validates all configured origins before starting.
- It operates on a temporary copy of `lw2-viewer`; the source checkout and its
  configuration are not modified.
- The token and DM are synthetic test values.
- Temporary processes and files are removed on exit.

## Run

Run this only against a separate checkout or copy of the audited vulnerable
revision. From the hardened repository root, for example:

```bash
GW_VIEWER_SOURCE=/path/to/lw2-viewer-a60d1e09 \
  python3 security-audit/poc/notification-xss-session-hijack/run_demo.py
```

The defaults expect the audit workspace layout used to produce the report:
`/workspace/ForumMagnum` and `/workspace/.onboarding`. Override those locations
with `GW_FORUM_SOURCE` and `GW_VIEWER_SETUP` when necessary. The viewer source
defaults to the repository containing this script and can be overridden with
`GW_VIEWER_SOURCE`.

Against the vulnerable baseline, expected final output includes:

```text
[PASS] injected JavaScript exfiltrated the local auth cookie
[PASS] raw tagRel notification executed in the GreaterWrong inbox
[PASS] backend rejected the conversation request without the token
[PASS] GreaterWrong replay forwarded loginToken=victim-demo-token
[PASS] protected synthetic DM was retrieved through GreaterWrong
```

The machine-readable result is written to `proof.json`; the rendered inbox is
captured as `proof-browser.png`, its DOM is saved as `proof-page.html`, and the
authenticated replay response is saved as `proof-conversation.html`.
