# Security policy

JustBetterAuth handles passwords, sessions and other people's OAuth tokens. A vulnerability in it is a vulnerability in every app that uses it, so please report one privately.

## Reporting a vulnerability

- **Do not open a public issue, discussion or pull request** for a vulnerability, and do not post it anywhere public until a fix is released.
- Report it through GitHub's private vulnerability reporting on the repository: **Security** tab, then **Report a vulnerability**.
- Include what you can: the affected version or commit, the configuration, the steps to reproduce, and what an attacker gains. A failing test is the best report.
- Never include real tokens, passwords or personal data. Redact them; a description of their shape is enough.

What happens next:

1. We acknowledge the report within 7 days.
2. We confirm or rule out the issue and agree on a disclosure date with you, 90 days at most from the report.
3. The fix ships in a release whose changelog names the issue and credits you, unless you prefer not to be named.

## Supported versions

| Version             | Supported                       |
| ------------------- | ------------------------------- |
| `0.x`, latest minor | yes                             |
| older `0.x` minors  | no: upgrade to the latest minor |

Before `1.0`, only the latest minor gets security fixes. The support policy for `1.0` and later will be written here when `1.0` ships.

## What is in scope

Anything that breaks a rule of the [security model](https://github.com/Say-Goodbi/A-DasHboarD/blob/main/packages/justbetterauth/ARCHITECTURE.md): token or secret disclosure, encryption or AAD flaws, session fixation or theft, CSRF or Origin bypasses, OAuth flow flaws (state, PKCE, nonce, issuer, redirect), account takeover through linking or email trust, rate-limit bypasses, enumeration beyond the limitations documented there, two-factor bypasses.

Out of scope, as the security model states: a compromised host, a malicious dependency, a user's compromised provider account, network-level denial of service, and the [known limitations](https://github.com/Say-Goodbi/A-DasHboarD/blob/main/packages/justbetterauth/ARCHITECTURE.md#known-limitations) listed there (a report that one of them is worse than described is welcome).

## Secure defaults

Token encryption, PKCE S256, session rotation, the CSRF Origin check and `HttpOnly` session cookies have no configuration switch. A report that one of them can be turned off is in scope.
