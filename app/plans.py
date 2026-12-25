"""Billing-shaped subscription plans.

No real payment provider is wired in. A plan change records a subscription
event and a prorated amount due, which is the shape a Stripe/Razorpay webhook
handler would consume in production.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Plan:
    name: str
    monthly_price_inr: int
    max_seats: int
    max_projects: int
    audit_log_days: int


PLANS: dict[str, Plan] = {
    "free": Plan("free", 0, max_seats=3, max_projects=2, audit_log_days=7),
    "pro": Plan("pro", 499, max_seats=15, max_projects=25, audit_log_days=90),
    "business": Plan(
        "business", 1499, max_seats=100, max_projects=500, audit_log_days=365
    ),
}


def get_plan(name: str) -> Plan:
    try:
        return PLANS[name]
    except KeyError:
        raise ValueError(f"unknown plan: {name!r}") from None


def prorated_amount_due(old: Plan, new: Plan, days_used_in_cycle: int) -> int:
    """Amount due (INR) when switching plans mid-cycle, 30-day cycle.

    Upgrades charge the difference for the remaining days; downgrades credit
    it back (negative amount). Rounded to whole rupees.
    """
    if not 0 <= days_used_in_cycle <= 30:
        raise ValueError("days_used_in_cycle must be between 0 and 30")
    remaining = 30 - days_used_in_cycle
    return round((new.monthly_price_inr - old.monthly_price_inr) * remaining / 30)
