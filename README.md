# CRAVORA Founder Authentication Backend

This package is a founder-only first release. The SQLite `executives` table already has a `role` field that supports adding a co-founder account later, but no co-founder login endpoint is enabled.

## Install

Use Node.js 20 or newer.

```bash
npm install
cp .env.example .env
```

Fill `.env` with real values on the server only. Do not commit `.env`.

## Generate secrets

Generate independent random values for `SESSION_SECRET`, `OTP_PEPPER`, and the temporary `ENROLLMENT_SECRET`. Example command:

```bash
node -e "console.log(require('node:crypto').randomBytes(48).toString('base64url'))"
```

Run it separately for each secret.

Generate a bcrypt hash for the founder password:

```bash
node --input-type=module -e "import bcrypt from 'bcryptjs'; console.log(await bcrypt.hash('REPLACE_WITH_YOUR_PASSWORD', 12));"
```

Run this locally in a trusted environment. Do not share the plaintext password or resulting production secrets in chat.

## Start

```bash
npm start
```

Health check:

```text
GET https://api.cravora.co.in/api/health
```

## Initial passkey enrollment

1. Temporarily set a strong `ENROLLMENT_SECRET` in the server environment.
2. Complete founder password and SMS OTP verification using the frontend.
3. Call `POST /api/webauthn/registration/options` with the current session cookie and header `X-Enrollment-Secret: <temporary-secret>`.
4. Use the browser's WebAuthn registration API (`startRegistration`) with the returned options.
5. POST `{ "response": <registration-response> }` to `/api/webauthn/registration/verify`, with the same session cookie and enrollment header.
6. Confirm the response says the passkey was enrolled.
7. Remove `ENROLLMENT_SECRET` from the server environment and restart the service.

Only the first founder passkey can be enrolled through this one-time route. Plan and test a secure recovery procedure before production launch.

## Frontend integration

All fetch requests must use `credentials: "include"`.

After password:
- `POST /api/auth/password` with `{ "password": "..." }`

Then:
- `POST /api/auth/otp/request` with `{}` 
- `POST /api/auth/otp/verify` with `{ "otp": "123456" }`

Then passkey:
- `POST /api/webauthn/authentication/options` with `{}`
- call `startAuthentication({ optionsJSON })`
- `POST /api/webauthn/authentication/verify` with `{ "response": credential }`

Before rendering the dashboard, call:
- `GET /api/auth/me`

Only render executive content when `/api/auth/me` returns `authenticated: true`.

Logout:
- `POST /api/auth/logout` with `{}`

## Important deployment notes

- `FRONTEND_ORIGIN` must exactly match the admin site's origin (scheme + hostname, no trailing slash).
- `WEBAUTHN_ORIGIN` must exactly match the origin used by the browser for passkey authentication.
- `RP_ID` must be the parent domain `cravora.co.in` for `admin.cravora.co.in`.
- Use HTTPS for both admin and API.
- The API must be served at `https://api.cravora.co.in` if the supplied frontend uses that URL.
- Configure the reverse proxy to forward the original host/protocol and use one trusted proxy hop only if that matches your hosting topology.
- The cookie domain `.cravora.co.in` shares the session cookie across subdomains. Keep `HttpOnly`, `Secure` in production, and `SameSite=Lax`.
- Keep SQLite files and `data/` outside public web roots, backed up, and writable only by the service account.
- The backend's password and OTP throttles are IP-based. Add infrastructure-level abuse protection/WAF and monitoring too.
- Test SMS delivery, cookie behavior, passkey enrollment, session expiry, logout, and recovery in staging before production.
- This is an implementation baseline, not a security certification. Have a qualified backend/security engineer review it before using it to protect real business or customer data.
