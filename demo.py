"""End-to-end demo + measured numbers for the README.

Run: python3 demo.py
Seeds two tenants, proves isolation/RBAC/plan limits, upgrades a plan with
proration, prints the audit trail, then benchmarks project creation and
tenant-scoped listing.
"""

import time

from app.service import NotFound, PlanLimitExceeded, PermissionDenied, SaaSService
from app.store import Store


def main() -> None:
    svc = SaaSService(Store())
    svc.register_tenant("Acme Labs", "owner@acme.test", "Acme Owner", "owner-pass-1")
    svc.register_tenant("Beta Co", "owner@beta.test", "Beta Owner", "beta-pass-123")
    acme = svc.authenticate(svc.login("owner@acme.test", "owner-pass-1", "acme-labs"))
    beta = svc.authenticate(svc.login("owner@beta.test", "beta-pass-123", "beta-co"))

    svc.invite_member(acme, "dev@acme.test", "Dev", "member", "dev-pass-1234")
    svc.invite_member(acme, "view@acme.test", "Viewer", "viewer", "viewer-pass-1")
    viewer = svc.authenticate(svc.login("view@acme.test", "viewer-pass-1", "acme-labs"))

    roadmap = svc.create_project(acme, "Acme Secret Roadmap")
    svc.create_project(acme, "Acme Mobile App")
    print("Acme usage (free plan):", svc.usage(acme))

    try:
        svc.get_project(beta, roadmap["id"])
    except NotFound:
        print("Isolation: Beta reading Acme's project -> NotFound (no id probing)")
    try:
        svc.create_project(viewer, "Viewer project")
    except PermissionDenied:
        print("RBAC: viewer creating a project -> PermissionDenied")
    try:
        svc.create_project(acme, "Third project on free plan")
    except PlanLimitExceeded as exc:
        print(f"Plan limit: {exc}")

    upgrade = svc.change_plan(acme, "pro", days_used_in_cycle=10)
    print("Upgrade free -> pro on day 10:", upgrade)
    svc.create_project(acme, "Third project on free plan")
    print("Acme usage (pro plan):", svc.usage(acme))

    print("\nAudit trail (newest first):")
    for row in svc.audit_trail(acme, limit=8):
        print(f"  {row['created_at']}  {row['action']:<22} {row['detail']}")

    # Benchmark: 400 project creates + 400 tenant-scoped lists, in-memory DB.
    svc.change_plan(acme, "business")
    start = time.perf_counter()
    for i in range(400):
        svc.create_project(acme, f"Bench project {i}")
    create_s = time.perf_counter() - start
    start = time.perf_counter()
    for _ in range(400):
        svc.list_projects(acme)
    list_s = time.perf_counter() - start
    print(f"\nBenchmark: 400 creates in {create_s:.3f}s "
          f"({400 / create_s:,.0f}/s); 400 tenant-scoped lists of "
          f"{svc.usage(acme)['projects_used']} projects in {list_s:.3f}s "
          f"({400 / list_s:,.0f}/s)")


if __name__ == "__main__":
    main()
