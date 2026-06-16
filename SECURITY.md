# Security Policy

AzProwl is an offensive-security tool. By design it issues real Microsoft
identity and ARM/Graph data-plane requests on behalf of whoever runs it.
Bugs in this code can leak credentials, generate unexpected audit-log
traffic in the target tenant, or write loot to the wrong place. Treat
findings here the same way you would in any auth / crypto / cloud tool.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for vulnerabilities. Instead,
use GitHub's private vulnerability reporting:

1. Open https://github.com/0xDanje/azprowl/security/advisories/new
2. Describe the issue, an impact assessment, and reproduction steps.

You will get an acknowledgement within 7 days. Once a fix is ready, a
public security advisory will be published and credit will be given to
the reporter (opt-out available).

## Scope

In scope:

- Credential / token handling in `internal/auth/`, `internal/store/`
- Output-path traversal or accidental writes outside `loot/` defaults
- SSE / HTTP handlers in `internal/server/` that could be triggered by
  any local process binding to `127.0.0.1:8080`
- Sensitive-data scan regexes that miss obvious patterns
- Anything that would cause AzProwl to issue requests against a tenant
  the operator did not intend

Out of scope:

- Reports about AzProwl successfully performing reconnaissance against a
  tenant where the operator holds a valid refresh token / cert — that is
  the documented purpose
- Reports about Microsoft / Azure / Entra behaviour itself
- DoS of the local web UI (it's localhost-only)

## Responsible use

AzProwl is intended for authorized security testing, CTF / lab
environments, and defensive review. Running it against a tenant you do
not have written authorization to assess may violate the Computer Fraud
and Abuse Act and equivalent laws elsewhere. Don't.
