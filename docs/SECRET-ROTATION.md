# Secret rotation

Use case: **CU78**. Secrets live in the git-ignored `.env` or in the host
secret store. They are not committed. Rotation below is the operator
sequence. It does not list password values.

| Secret | Where it is read | Effect of rotation |
|--------|------------------|--------------------|
| `JWT_SECRET` | `jwt.secret` in `JwtTokenService` | Every existing token fails signature checks. Users log in again. `revoked_tokens` does not need to be replayed for the old key |
| `NOTAIRE_MFA_ENCRYPTION_KEY` | `AesGcmSecretCipherAdapter`, Base64 of 32 bytes | Existing TOTP secrets no longer decrypt. Affected users re-enrol. Do not rotate this during an incident unless the key itself is exposed |
| `ACTUATOR_USER` / `ACTUATOR_PASSWORD` | Actuator basic authentication | Prometheus and anyone using the old password lose access. `ProductionCredentialsGuard` refuses an empty, short, or `change-me` password in production |
| `APP_ADMIN_PASSWORD` | `DataInitializer` on an empty user table | Does not rewrite an admin row that already exists. Reset that row with a new hash out of band, then restart |
| `POSTGRES_PASSWORD` | Spring datasource and the database role | `ALTER USER`, update `.env`, restart the API. Take a backup first |
| `COOKIE_SECURE` | `auth.cookie.secure` | Not a secret. Production compose defaults it to true. Leave it true when TLS terminates in front of the proxy |
| GitHub token used by an agent | Host credential store | Revoke it at GitHub. Do not put the replacement in a commit, a catalog, or a log |

## Order when a signing key is exposed

1. Put the API in the maintenance window the operator already uses.
2. Generate a new `JWT_SECRET` of at least 32 bytes outside the repository.
3. Update the host environment and restart `backend-api`.
4. Confirm `GET /api/v1/people` without a new login returns 401, and a fresh
   login returns 200. `authn_probe.py` is the check.
5. If the MFA key was stored next to the signing key and may have been copied,
   rotate `NOTAIRE_MFA_ENCRYPTION_KEY` only after staff can re-enrol. Otherwise
   leave it.
6. Write the incident note. Record the time of the restart, not the secret.

## What not to do

Do not commit a `.env`. Do not widen CORS or set `COOKIE_SECURE=false` in
production to finish a rotation. Do not reuse the repository placeholder
`notaire-default-secret-key-change-in-production-!!`; startup rejects it.
