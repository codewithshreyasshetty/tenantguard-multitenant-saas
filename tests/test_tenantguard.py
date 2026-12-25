import unittest

from app.plans import get_plan, prorated_amount_due
from app.security import hash_password, verify_password
from app.service import (
    AuthError,
    NotFound,
    PermissionDenied,
    PlanLimitExceeded,
    SaaSService,
    ValidationError,
    slugify,
)
from app.store import Store


def fresh_service():
    svc = SaaSService(Store())
    svc.register_tenant("Acme Labs", "owner@acme.test", "Acme Owner", "owner-pass-1")
    token = svc.login("owner@acme.test", "owner-pass-1", "acme-labs")
    return svc, svc.authenticate(token)


class RegistrationAndAuth(unittest.TestCase):
    def test_register_creates_owner_on_free_plan(self):
        svc, owner = fresh_service()
        usage = svc.usage(owner)
        self.assertEqual((usage["plan"], usage["seats_used"]), ("free", 1))
        self.assertEqual(owner.role, "owner")

    def test_duplicate_email_rejected(self):
        svc, _ = fresh_service()
        with self.assertRaises(ValidationError):
            svc.register_tenant("Other Co", "owner@acme.test", "X", "password-123")

    def test_duplicate_tenant_slug_rejected(self):
        svc, _ = fresh_service()
        with self.assertRaises(ValidationError):
            svc.register_tenant("Acme Labs!", "new@x.test", "X", "password-123")

    def test_invalid_email_rejected(self):
        svc = SaaSService(Store())
        with self.assertRaises(ValidationError):
            svc.register_tenant("Acme", "not-an-email", "X", "password-123")

    def test_short_password_rejected(self):
        svc = SaaSService(Store())
        with self.assertRaises(ValueError):
            svc.register_tenant("Acme", "a@b.test", "X", "short")

    def test_wrong_password_and_unknown_user_same_error(self):
        svc, _ = fresh_service()
        for email, pw in [("owner@acme.test", "wrong-pass"), ("ghost@x.test", "owner-pass-1")]:
            with self.assertRaises(AuthError) as ctx:
                svc.login(email, pw, "acme-labs")
            self.assertEqual(str(ctx.exception), "invalid email or password")

    def test_login_to_tenant_you_do_not_belong_to_fails(self):
        svc, _ = fresh_service()
        svc.register_tenant("Beta Co", "b@beta.test", "B", "beta-pass-123")
        with self.assertRaises(AuthError):
            svc.login("owner@acme.test", "owner-pass-1", "beta-co")

    def test_logout_invalidates_session(self):
        svc, _ = fresh_service()
        token = svc.login("owner@acme.test", "owner-pass-1", "acme-labs")
        svc.logout(token)
        with self.assertRaises(AuthError):
            svc.authenticate(token)

    def test_password_hashing_round_trip_and_salt(self):
        h1, h2 = hash_password("correct horse"), hash_password("correct horse")
        self.assertNotEqual(h1, h2)  # random salt
        self.assertTrue(verify_password("correct horse", h1))
        self.assertFalse(verify_password("wrong horse", h1))
        self.assertFalse(verify_password("correct horse", "garbage"))


class TenantIsolation(unittest.TestCase):
    def setUp(self):
        self.svc, self.acme = fresh_service()
        self.svc.register_tenant("Beta Co", "b@beta.test", "B", "beta-pass-123")
        self.beta = self.svc.authenticate(
            self.svc.login("b@beta.test", "beta-pass-123", "beta-co"))
        self.acme_project = self.svc.create_project(self.acme, "Acme Secret Roadmap")

    def test_other_tenant_cannot_read_project(self):
        with self.assertRaises(NotFound):  # not 403: no id probing
            self.svc.get_project(self.beta, self.acme_project["id"])

    def test_other_tenant_cannot_delete_project(self):
        with self.assertRaises(NotFound):
            self.svc.delete_project(self.beta, self.acme_project["id"])
        self.assertEqual(len(self.svc.list_projects(self.acme)), 1)

    def test_project_lists_are_scoped(self):
        self.svc.create_project(self.beta, "Beta Project")
        self.assertEqual([p["name"] for p in self.svc.list_projects(self.acme)],
                         ["Acme Secret Roadmap"])
        self.assertEqual([p["name"] for p in self.svc.list_projects(self.beta)],
                         ["Beta Project"])

    def test_member_lists_and_audit_are_scoped(self):
        self.assertEqual([m["email"] for m in self.svc.list_members(self.beta)],
                         ["b@beta.test"])
        actions = [a["action"] for a in self.svc.audit_trail(self.beta)]
        self.assertNotIn("project.created", actions)


class RolesAndLimits(unittest.TestCase):
    def setUp(self):
        self.svc, self.owner = fresh_service()
        self.svc.invite_member(self.owner, "view@acme.test", "Viewer", "viewer",
                               "viewer-pass-1")
        self.viewer = self.svc.authenticate(
            self.svc.login("view@acme.test", "viewer-pass-1", "acme-labs"))

    def test_viewer_is_read_only(self):
        with self.assertRaises(PermissionDenied):
            self.svc.create_project(self.viewer, "Nope")
        self.assertEqual(self.svc.list_projects(self.viewer), [])

    def test_viewer_cannot_invite_or_read_audit(self):
        with self.assertRaises(PermissionDenied):
            self.svc.invite_member(self.viewer, "x@acme.test", "X", "member", "password-123")
        with self.assertRaises(PermissionDenied):
            self.svc.audit_trail(self.viewer)

    def test_free_plan_seat_limit(self):
        # owner + viewer = 2 of 3 free seats; one more fits, the next does not
        self.svc.invite_member(self.owner, "m1@acme.test", "M1", "member", "password-123")
        with self.assertRaises(PlanLimitExceeded):
            self.svc.invite_member(self.owner, "m2@acme.test", "M2", "member", "password-123")

    def test_free_plan_project_limit_then_upgrade_lifts_it(self):
        self.svc.create_project(self.owner, "P1")
        self.svc.create_project(self.owner, "P2")
        with self.assertRaises(PlanLimitExceeded):
            self.svc.create_project(self.owner, "P3")
        self.svc.change_plan(self.owner, "pro")
        self.assertEqual(self.svc.create_project(self.owner, "P3")["name"], "P3")

    def test_only_owner_changes_plan(self):
        self.svc.invite_member(self.owner, "adm@acme.test", "Adm", "admin", "password-123")
        admin = self.svc.authenticate(
            self.svc.login("adm@acme.test", "password-123", "acme-labs"))
        with self.assertRaises(PermissionDenied):
            self.svc.change_plan(admin, "pro")

    def test_owner_role_is_protected(self):
        with self.assertRaises(PermissionDenied):
            self.svc.change_role(self.owner, self.owner.user_id, "member")
        with self.assertRaises(PermissionDenied):
            self.svc.remove_member(self.owner, self.owner.user_id)
        with self.assertRaises(ValidationError):
            self.svc.invite_member(self.owner, "x@acme.test", "X", "owner", "password-123")

    def test_removed_member_loses_session(self):
        token = self.svc.login("view@acme.test", "viewer-pass-1", "acme-labs")
        self.svc.remove_member(self.owner, self.viewer.user_id)
        with self.assertRaises(AuthError):
            self.svc.authenticate(token)

    def test_role_change_takes_effect(self):
        self.svc.change_role(self.owner, self.viewer.user_id, "member")
        promoted = self.svc.authenticate(
            self.svc.login("view@acme.test", "viewer-pass-1", "acme-labs"))
        self.assertEqual(self.svc.create_project(promoted, "Now allowed")["name"],
                         "Now allowed")


class BillingAndAudit(unittest.TestCase):
    def test_proration_upgrade_and_downgrade(self):
        free, pro, biz = get_plan("free"), get_plan("pro"), get_plan("business")
        self.assertEqual(prorated_amount_due(free, pro, 0), 499)
        self.assertEqual(prorated_amount_due(free, pro, 15), 250)  # half cycle
        self.assertEqual(prorated_amount_due(biz, pro, 0), -1000)  # credit
        with self.assertRaises(ValueError):
            prorated_amount_due(free, pro, 31)

    def test_plan_change_records_event_and_audit(self):
        svc, owner = fresh_service()
        result = svc.change_plan(owner, "pro", days_used_in_cycle=10)
        self.assertEqual(result["amount_due_inr"], round(499 * 20 / 30))
        actions = [a["action"] for a in svc.audit_trail(owner)]
        self.assertIn("billing.plan_changed", actions)
        with self.assertRaises(ValidationError):
            svc.change_plan(owner, "pro")  # already on it

    def test_audit_trail_covers_sensitive_actions(self):
        svc, owner = fresh_service()
        svc.invite_member(owner, "m@acme.test", "M", "member", "password-123")
        svc.create_project(owner, "Roadmap")
        actions = {a["action"] for a in svc.audit_trail(owner)}
        self.assertTrue({"tenant.created", "auth.login", "member.invited",
                         "project.created"} <= actions)

    def test_slugify(self):
        self.assertEqual(slugify("  Acme Labs, Inc. "), "acme-labs-inc")
        with self.assertRaises(ValidationError):
            slugify("!!!")


if __name__ == "__main__":
    unittest.main()
