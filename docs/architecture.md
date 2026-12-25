# TenantGuard architecture notes

## Tenancy model

Shared database, shared schema, `tenant_id` on every tenant-owned row
(`memberships`, `sessions`, `projects`, `audit_log`, `subscription_events`).
This is the standard starting point for B2B SaaS: one deployment, cheap
operations, and isolation enforced in one place — the service layer.

The key decision: **a session carries its tenant**. `login(email, password,
tenant_slug)` verifies membership and mints a token bound to that
(user, tenant) pair. No API accepts a tenant id from the client, so the
whole class of "change the id in the URL" attacks has nothing to grab.

## Why 404, not 403, for other tenants' data

A 403 confirms the resource exists. Returning the same 404 as a
non-existent id means an attacker enumerating ids learns nothing. Within
your own tenant, role failures are honest 403s — you already know the data
exists.

## Where checks live

`app/service.py` only. The HTTP layer (`app/server.py`) parses JSON, resolves
the Bearer token to a `Session`, and maps exceptions to status codes
(`AuthError` 401, `PlanLimitExceeded` 402, `PermissionDenied` 403,
`NotFound` 404, `ValidationError` 422). If a second client (mobile, CLI)
appears, it inherits every rule for free.

## Billing shape

`change_plan` is owner-only, computes proration over a 30-day cycle, updates
the tenant, and writes both a `subscription_events` row (the money record)
and an `audit_log` row (the who-did-it record). Swapping in Stripe/Razorpay
means: create a checkout session, and on the `invoice.paid` webhook call the
same code path with the provider's amount.

## Production next steps

1. Postgres + row-level security (`USING (tenant_id = current_setting(...))`)
   as defence-in-depth under the service-layer checks.
2. Invite links: expiring, single-use, hashed tokens instead of temp passwords.
3. Login rate limiting + lockout, refresh-token rotation, MFA for owners.
4. Audit retention job honouring each plan's `audit_log_days`.
5. Per-tenant data export/delete (GDPR-style) using the same tenant scoping.
