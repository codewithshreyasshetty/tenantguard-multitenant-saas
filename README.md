# 🛡️ TenantGuard — Multi-Tenant SaaS Workspace Platform

**Live demo:** https://codewithshreyasshetty.github.io/tenantguard-multitenant-saas/

A full-stack SaaS platform where many companies (tenants) share one app
without ever seeing each other's data: registration, login, role-based
access, billing-shaped plans with enforced limits, and a full audit trail.
Built with the Python standard library + SQLite — zero dependencies, so it
runs anywhere with `python3`.

## The problem it solves

Multi-tenancy is where SaaS products leak data. The classic bugs: an
endpoint that trusts a `tenant_id` from the request, a role check that only
exists in the UI, a plan limit enforced only by hiding a button, and no
record of who did what. TenantGuard puts every one of those checks in the
service layer, server-side, and tests them.

## Security design

- **Sessions are bound to one (user, tenant) pair.** There is no parameter a
  client can change to act on another tenant.
- **Cross-tenant reads return `404 Not Found`**, identical to a non-existent
  id — ids of other tenants' data cannot be probed.
- **RBAC:** `owner > admin > member > viewer`. Viewers are read-only; only
  owner/admin manage members and read the audit trail; only the owner
  changes the plan; the owner role itself cannot be changed or removed.
- **Passwords:** PBKDF2-HMAC-SHA256, 120k iterations, per-password salt.
  **Session tokens:** random, only their SHA-256 hash is stored.
- **No user enumeration:** unknown email, wrong password, and "not a member
  of that tenant" all return the same error.
- **Plan limits enforced on every write** (seats + projects), returning
  `402 PlanLimitExceeded` — not just hidden in the UI.
- **Audit trail:** tenant creation, logins, invites, role changes, project
  create/delete and plan changes are all recorded per tenant.
- Parameterised SQL everywhere; security headers (`nosniff`, `DENY` framing,
  `no-referrer`) on every HTTP response; secrets only via environment
  (see `.env.example`), never committed.

## Plans (billing-shaped)

| Plan | Price | Seats | Projects | Audit retention |
|---|---|---|---|---|
| Free | ₹0/mo | 3 | 2 | 7 days |
| Pro | ₹499/mo | 15 | 25 | 90 days |
| Business | ₹1,499/mo | 100 | 500 | 365 days |

Plan changes compute a **prorated amount due** for the remaining days of a
30-day cycle (upgrades charge, downgrades credit) and record a
`subscription_events` row — the exact shape a Stripe/Razorpay webhook
handler would consume. No real payments are processed.

## Architecture

```
index.html          Interactive dashboard demo (also served by the API server)
app/
  security.py       PBKDF2 password hashing, hashed session tokens
  plans.py          Plan definitions + proration maths
  store.py          SQLite schema, parameterised queries only
  service.py        Business logic: auth, RBAC, limits, audit (all checks here)
  server.py         Zero-dependency JSON HTTP API (http.server)
tests/              25 unit tests: auth, isolation, RBAC, limits, billing, audit
demo.py             End-to-end demo + benchmark (output in sample_output.txt)
docs/architecture.md  Design notes and production next steps
```

## Run it

```bash
python3 demo.py                       # seeded demo + benchmark
python3 -m unittest discover -s tests -v
python3 -m app.server                 # http://127.0.0.1:8000 (dashboard + API)
```

API quickstart:

```bash
curl -X POST localhost:8000/api/register -d '{"tenant_name":"Acme Labs","email":"o@acme.test","display_name":"O","password":"owner-pass-1"}'
curl -X POST localhost:8000/api/login    -d '{"email":"o@acme.test","password":"owner-pass-1","tenant_slug":"acme-labs"}'
# -> {"token": "..."}  then:  Authorization: Bearer <token>
curl localhost:8000/api/usage -H "Authorization: Bearer <token>"
```

Endpoints: `POST /api/register`, `POST /api/login`, `POST /api/logout`,
`GET|POST /api/members`, `GET|POST /api/projects`,
`GET|DELETE /api/projects/<id>`, `POST /api/plan`, `GET /api/usage`,
`GET /api/audit`.

## Measured results (this machine, `python3 demo.py`)

- **25/25 tests pass** (auth, tenant isolation, RBAC, seat/project limits,
  proration, audit coverage).
- Demo proves: Beta Co reading Acme's project → `NotFound`; viewer creating
  a project → `PermissionDenied`; 3rd project on Free → `PlanLimitExceeded`;
  Free→Pro upgrade on day 10 → **₹333 prorated** (₹499 × 20/30).
- Benchmark (in-memory SQLite): **400 project creates in 0.008s
  (~49,000/s)**; **400 tenant-scoped lists of 403 projects in 0.153s
  (~2,600/s)**. Full output: `sample_output.txt`.

## What I'd add in production

Postgres with row-level security as a second isolation layer, email-verified
invites with expiring tokens, refresh-token rotation, rate limiting on
`/api/login`, a real payment provider webhook for plan changes, and audit-log
retention jobs per plan. See `docs/architecture.md`.

MIT licensed. Demo data only — no real accounts, emails or payments.
