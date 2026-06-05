# concord-plugin-okta

Concord plugin for Okta. Collects user + MFA factor evidence.

## Evidence types

- `users_mfa` — active users with their factors and a `has_strong_mfa` flag
- `users_offboarding` — suspended/deprovisioned users

## Required env

- `OKTA_ORG_URL` — e.g. `https://acme.okta.com`
- `OKTA_API_TOKEN`

## Install

```sh
make install
```
