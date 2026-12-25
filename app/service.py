"""TenantGuard business logic: multi-tenant SaaS with auth, RBAC, plan
limits and an audit trail.

Security invariants enforced here (not in the HTTP layer):
- A session is bound to one (user, tenant) pair; there is no way to act on
  another tenant by changing an id in a request.
- Cross-tenant lookups return NotFound, never PermissionDenied, so ids of
  other tenants' data cannot be probed.
- Roles: owner > admin > member > viewer. Viewers are read-only; only
  owner/admin manage members; only the owner changes the plan.
- Plan seat/project limits are checked server-side on every write.
- Every sensitive action writes an audit-log row in the same operation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .plans import get_plan, prorated_amount_due
from .security import hash_password, hash_token, new_session_token, verify_password
from .store import Store, now_iso

ROLES = ("owner", "admin", "member", "viewer")
_ROLE_RANK = {role: len(ROLES) - i for i, role in enumerate(ROLES)}
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SLUG_RE = re.compile(r"[^a-z0-9]+")


class SaaSError(Exception):
    status = 400


class ValidationError(SaaSError):
    status = 422


class AuthError(SaaSError):
    status = 401


class PermissionDenied(SaaSError):
    status = 403


class NotFound(SaaSError):
    status = 404


class PlanLimitExceeded(SaaSError):
    status = 402


@dataclass(frozen=True)
class Session:
    user_id: int
    tenant_id: int
    role: str
    email: str


def slugify(name: str) -> str:
    slug = _SLUG_RE.sub("-", name.strip().lower()).strip("-")
    if not slug:
        raise ValidationError("tenant name must contain letters or digits")
    return slug


class SaaSService:
    def __init__(self, store: Store | None = None, session_ttl_hours: int = 24):
        self.store = store or Store()
        self.session_ttl_hours = session_ttl_hours

    # -- audit -----------------------------------------------------------
    def _audit(self, tenant_id: int, actor: int | None, action: str, detail: str = ""):
        self.store.execute(
            "INSERT INTO audit_log (tenant_id, actor_user_id, action, detail, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (tenant_id, actor, action, detail, now_iso()),
        )

    # -- registration / auth ---------------------------------------------
    def register_tenant(self, tenant_name: str, email: str, display_name: str,
                        password: str) -> dict:
        email = email.strip().lower()
        if not _EMAIL_RE.match(email):
            raise ValidationError("invalid email address")
        slug = slugify(tenant_name)
        if self.store.one("SELECT id FROM users WHERE email = ?", (email,)):
            raise ValidationError("email already registered")
        if self.store.one("SELECT id FROM tenants WHERE slug = ?", (slug,)):
            raise ValidationError("tenant name already taken")
        tenant_id = self.store.execute(
            "INSERT INTO tenants (name, slug, plan, created_at) VALUES (?, ?, 'free', ?)",
            (tenant_name.strip(), slug, now_iso()),
        ).lastrowid
        user_id = self.store.execute(
            "INSERT INTO users (email, display_name, password_hash, created_at)"
            " VALUES (?, ?, ?, ?)",
            (email, display_name.strip(), hash_password(password), now_iso()),
        ).lastrowid
        self.store.execute(
            "INSERT INTO memberships (tenant_id, user_id, role) VALUES (?, ?, 'owner')",
            (tenant_id, user_id),
        )
        self._audit(tenant_id, user_id, "tenant.created", slug)
        return {"tenant_id": tenant_id, "slug": slug, "user_id": user_id, "plan": "free"}

    def login(self, email: str, password: str, tenant_slug: str) -> str:
        """Return a session token bound to this user + tenant."""
        user = self.store.one(
            "SELECT * FROM users WHERE email = ?", (email.strip().lower(),)
        )
        # Same error for unknown email and wrong password: no user enumeration.
        if user is None or not verify_password(password, user["password_hash"]):
            raise AuthError("invalid email or password")
        tenant = self.store.one("SELECT * FROM tenants WHERE slug = ?", (tenant_slug,))
        if tenant is None:
            raise AuthError("invalid email or password")
        member = self.store.one(
            "SELECT role FROM memberships WHERE tenant_id = ? AND user_id = ?",
            (tenant["id"], user["id"]),
        )
        if member is None:
            raise AuthError("invalid email or password")
        token = new_session_token()
        expires = datetime.now(timezone.utc) + timedelta(hours=self.session_ttl_hours)
        self.store.execute(
            "INSERT INTO sessions (token_hash, user_id, tenant_id, expires_at)"
            " VALUES (?, ?, ?, ?)",
            (hash_token(token), user["id"], tenant["id"],
             expires.isoformat(timespec="seconds")),
        )
        self._audit(tenant["id"], user["id"], "auth.login", user["email"])
        return token

    def authenticate(self, token: str) -> Session:
        row = self.store.one(
            "SELECT s.user_id, s.tenant_id, s.expires_at, m.role, u.email"
            " FROM sessions s"
            " JOIN memberships m ON m.tenant_id = s.tenant_id AND m.user_id = s.user_id"
            " JOIN users u ON u.id = s.user_id"
            " WHERE s.token_hash = ?",
            (hash_token(token),),
        )
        if row is None:
            raise AuthError("invalid session")
        if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
            raise AuthError("session expired")
        return Session(row["user_id"], row["tenant_id"], row["role"], row["email"])

    def logout(self, token: str) -> None:
        session = self.authenticate(token)
        self.store.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(token),))
        self._audit(session.tenant_id, session.user_id, "auth.logout", session.email)

    # -- helpers -----------------------------------------------------------
    def _require(self, session: Session, minimum_role: str) -> None:
        if _ROLE_RANK[session.role] < _ROLE_RANK[minimum_role]:
            raise PermissionDenied(f"requires {minimum_role} role or above")

    def _tenant(self, tenant_id: int):
        return self.store.one("SELECT * FROM tenants WHERE id = ?", (tenant_id,))

    def _seat_count(self, tenant_id: int) -> int:
        return self.store.one(
            "SELECT COUNT(*) AS n FROM memberships WHERE tenant_id = ?", (tenant_id,)
        )["n"]

    def _project_count(self, tenant_id: int) -> int:
        return self.store.one(
            "SELECT COUNT(*) AS n FROM projects WHERE tenant_id = ?", (tenant_id,)
        )["n"]

    # -- members -----------------------------------------------------------
    def invite_member(self, session: Session, email: str, display_name: str,
                      role: str, temp_password: str) -> dict:
        self._require(session, "admin")
        if role not in ROLES or role == "owner":
            raise ValidationError("role must be admin, member or viewer")
        email = email.strip().lower()
        if not _EMAIL_RE.match(email):
            raise ValidationError("invalid email address")
        tenant = self._tenant(session.tenant_id)
        plan = get_plan(tenant["plan"])
        if self._seat_count(session.tenant_id) >= plan.max_seats:
            raise PlanLimitExceeded(
                f"{plan.name} plan allows {plan.max_seats} seats; upgrade to add more"
            )
        user = self.store.one("SELECT id FROM users WHERE email = ?", (email,))
        if user is None:
            user_id = self.store.execute(
                "INSERT INTO users (email, display_name, password_hash, created_at)"
                " VALUES (?, ?, ?, ?)",
                (email, display_name.strip(), hash_password(temp_password), now_iso()),
            ).lastrowid
        else:
            user_id = user["id"]
            if self.store.one(
                "SELECT role FROM memberships WHERE tenant_id = ? AND user_id = ?",
                (session.tenant_id, user_id),
            ):
                raise ValidationError("user is already a member of this tenant")
        self.store.execute(
            "INSERT INTO memberships (tenant_id, user_id, role) VALUES (?, ?, ?)",
            (session.tenant_id, user_id, role),
        )
        self._audit(session.tenant_id, session.user_id, "member.invited",
                    f"{email} as {role}")
        return {"user_id": user_id, "email": email, "role": role}

    def list_members(self, session: Session) -> list[dict]:
        rows = self.store.all(
            "SELECT u.id, u.email, u.display_name, m.role FROM memberships m"
            " JOIN users u ON u.id = m.user_id WHERE m.tenant_id = ? ORDER BY u.id",
            (session.tenant_id,),
        )
        return [dict(r) for r in rows]

    def change_role(self, session: Session, user_id: int, new_role: str) -> None:
        self._require(session, "admin")
        if new_role not in ROLES or new_role == "owner":
            raise ValidationError("role must be admin, member or viewer")
        target = self.store.one(
            "SELECT role FROM memberships WHERE tenant_id = ? AND user_id = ?",
            (session.tenant_id, user_id),
        )
        if target is None:
            raise NotFound("member not found")
        if target["role"] == "owner":
            raise PermissionDenied("the owner role cannot be changed")
        self.store.execute(
            "UPDATE memberships SET role = ? WHERE tenant_id = ? AND user_id = ?",
            (new_role, session.tenant_id, user_id),
        )
        self._audit(session.tenant_id, session.user_id, "member.role_changed",
                    f"user {user_id}: {target['role']} -> {new_role}")

    def remove_member(self, session: Session, user_id: int) -> None:
        self._require(session, "admin")
        target = self.store.one(
            "SELECT role FROM memberships WHERE tenant_id = ? AND user_id = ?",
            (session.tenant_id, user_id),
        )
        if target is None:
            raise NotFound("member not found")
        if target["role"] == "owner":
            raise PermissionDenied("the owner cannot be removed")
        self.store.execute(
            "DELETE FROM memberships WHERE tenant_id = ? AND user_id = ?",
            (session.tenant_id, user_id),
        )
        self.store.execute(
            "DELETE FROM sessions WHERE tenant_id = ? AND user_id = ?",
            (session.tenant_id, user_id),
        )
        self._audit(session.tenant_id, session.user_id, "member.removed", f"user {user_id}")

    # -- projects ------------------------------------------------------------
    def create_project(self, session: Session, name: str) -> dict:
        self._require(session, "member")
        if not name.strip():
            raise ValidationError("project name is required")
        tenant = self._tenant(session.tenant_id)
        plan = get_plan(tenant["plan"])
        if self._project_count(session.tenant_id) >= plan.max_projects:
            raise PlanLimitExceeded(
                f"{plan.name} plan allows {plan.max_projects} projects; upgrade for more"
            )
        project_id = self.store.execute(
            "INSERT INTO projects (tenant_id, name, created_by, created_at)"
            " VALUES (?, ?, ?, ?)",
            (session.tenant_id, name.strip(), session.user_id, now_iso()),
        ).lastrowid
        self._audit(session.tenant_id, session.user_id, "project.created", name.strip())
        return {"id": project_id, "name": name.strip(), "tenant_id": session.tenant_id}

    def list_projects(self, session: Session) -> list[dict]:
        rows = self.store.all(
            "SELECT id, name, created_by, created_at FROM projects"
            " WHERE tenant_id = ? ORDER BY id",
            (session.tenant_id,),
        )
        return [dict(r) for r in rows]

    def get_project(self, session: Session, project_id: int) -> dict:
        row = self.store.one(
            "SELECT id, name, created_by, created_at FROM projects"
            " WHERE id = ? AND tenant_id = ?",
            (project_id, session.tenant_id),
        )
        if row is None:  # also covers another tenant's project: no id probing
            raise NotFound("project not found")
        return dict(row)

    def delete_project(self, session: Session, project_id: int) -> None:
        self._require(session, "admin")
        project = self.get_project(session, project_id)
        self.store.execute(
            "DELETE FROM projects WHERE id = ? AND tenant_id = ?",
            (project_id, session.tenant_id),
        )
        self._audit(session.tenant_id, session.user_id, "project.deleted", project["name"])

    # -- billing-shaped plan changes ------------------------------------------
    def change_plan(self, session: Session, new_plan_name: str,
                    days_used_in_cycle: int = 0) -> dict:
        self._require(session, "owner")
        tenant = self._tenant(session.tenant_id)
        old_plan, new_plan = get_plan(tenant["plan"]), get_plan(new_plan_name)
        if old_plan.name == new_plan.name:
            raise ValidationError(f"already on the {new_plan.name} plan")
        amount = prorated_amount_due(old_plan, new_plan, days_used_in_cycle)
        self.store.execute(
            "UPDATE tenants SET plan = ? WHERE id = ?", (new_plan.name, session.tenant_id)
        )
        self.store.execute(
            "INSERT INTO subscription_events"
            " (tenant_id, from_plan, to_plan, amount_due_inr, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (session.tenant_id, old_plan.name, new_plan.name, amount, now_iso()),
        )
        self._audit(session.tenant_id, session.user_id, "billing.plan_changed",
                    f"{old_plan.name} -> {new_plan.name}, amount due INR {amount}")
        return {"from_plan": old_plan.name, "to_plan": new_plan.name,
                "amount_due_inr": amount}

    # -- reporting --------------------------------------------------------------
    def usage(self, session: Session) -> dict:
        tenant = self._tenant(session.tenant_id)
        plan = get_plan(tenant["plan"])
        return {
            "tenant": tenant["slug"],
            "plan": plan.name,
            "seats_used": self._seat_count(session.tenant_id),
            "seats_limit": plan.max_seats,
            "projects_used": self._project_count(session.tenant_id),
            "projects_limit": plan.max_projects,
            "monthly_price_inr": plan.monthly_price_inr,
        }

    def audit_trail(self, session: Session, limit: int = 50) -> list[dict]:
        self._require(session, "admin")
        rows = self.store.all(
            "SELECT id, actor_user_id, action, detail, created_at FROM audit_log"
            " WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
            (session.tenant_id, max(1, min(limit, 500))),
        )
        return [dict(r) for r in rows]
