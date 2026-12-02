# Security audit materials

This directory contains the local-only security review materials for
`lw2-viewer` revision `a60d1e09ae6dad8993b8d694a44c7efc05508e98`.

- [`REPORT.md`](REPORT.md) is the full audit report and remediation guidance.
- [`poc/notification-xss-session-hijack`](poc/notification-xss-session-hijack)
  reproduces GW-10 against the audited vulnerable revision using the real
  viewer with a loopback-only synthetic backend. The hardened branch rejects
  the PoC because the raw notification sink is no longer present.
- [`../tests/sanitizer-fuzz.lisp`](../tests/sanitizer-fuzz.lisp) exercises the
  HTML, URL, CSS, and image-policy hardening added on this branch.
- [`../tests/security-hardening.lisp`](../tests/security-hardening.lisp)
  regression-tests notification encoding and serialized cookie attributes.

No proof targets a production forum. The PoC rejects non-loopback origins and
blocks non-loopback browser requests.
