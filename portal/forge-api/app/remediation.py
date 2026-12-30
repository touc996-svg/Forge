"""Bounded local Terraform remediation review; existing approval and worker only."""

from . import terraform_policy
from .governance import fail


def review(jobs, tx, source):
    if source["action"] != "terraform.plan":
        fail(409, "Remediation requires a successful local Terraform plan")
    data = jobs.result(source)
    policy = terraform_policy.require_current(
        tx, source, jobs.g.key, source["workspace"], data
    )
    if not data["has_changes"] or not policy["counts"]["changes"]:
        fail(409, "No actionable Terraform plan changes")
    # The underlying worker accepts generated local terraform_data only.
    risk = "high" if policy["counts"]["deletes"] else "standard"
    return {
        "source_id": source["id"],
        "workspace": source["workspace"],
        "plan_digest": data["plan_digest"],
        "policy": policy,
        "risk": risk,
        "required_approver_role": "admin" if risk == "high" else "approver_or_admin",
        "operations": data["changes"],
        "scope": "Local generated Terraform only; independent approval and budget required, no provider mutation or automatic recovery.",
    }
