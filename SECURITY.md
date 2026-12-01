# Security Policy

## Supported versions

Security fixes are released for the latest minor version.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them
privately through GitHub's
[private vulnerability reporting](https://github.com/AaronDennis07/Validthru/security/advisories/new).

Include a description, affected versions, reproduction steps and the impact
you foresee. You can expect an acknowledgement within a few days and a fix or
mitigation plan after triage. We are happy to credit reporters in the release
notes.

## Scope notes

- All dashboard users are administrators by design. Restricting what an
  authenticated administrator can do is not in scope (see the roadmap for
  RBAC).
- Monitors and webhooks make outbound connections to administrator-chosen
  destinations. Enable `VALIDTHRU_WEBHOOK_BLOCK_PRIVATE` if administrators
  should not be able to reach internal addresses through webhooks.
