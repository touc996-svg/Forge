"""Governed local actions. All authorization and effects share a transaction."""

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import time
import uuid

from fastapi import HTTPException

from .store import DB

ROLES = {"viewer", "operator", "approver", "admin"}
NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")
ACTIONS = {"network.check", "artifact.digest", "catalog.register", "policy.workload"}
ENVIRONMENTS = {"development", "staging", "production"}


def fail(status, message):
    raise HTTPException(status, message)


def canon(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def now():
    return int(time.time())


def identifier(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        fail(422, "Invalid identifier")
    return value


def password_hash(password, salt=None):
    if not isinstance(password, str) or not 12 <= len(password) <= 256:
        fail(422, "Password must contain 12–256 characters")
    salt = salt or secrets.token_hex(16)
    digest = hashlib.scrypt(
        password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1
    )
    return salt + ":" + digest.hex()


def exact(params, keys):
    if not isinstance(params, dict) or set(params) != set(keys):
        fail(422, "Unexpected or missing action parameters")


def validate(action, params):
    from . import (
        dev_leases,
        durable,
        finance,
        network_security,
        operations,
        secret_rotation,
        topology,
    )

    if action == secret_rotation.ACTION:
        return secret_rotation.validate(params)
    if action in dev_leases.ACTIONS:
        return dev_leases.validate(action, params)
    if action == "network.route.evaluate":
        return topology.validate_network(params)
    if action in finance.ACTIONS:
        return finance.validate(action, params)
    if action == durable.ACTION:
        return durable.validate_queue(params)
    if action == "network.firewall.evaluate":
        return network_security.validate_firewall(params)
    if action == "operations.runbook.execute":
        return operations.validate_runbook_reference(params)
    if action in operations.ACTIONS:
        return operations.validate(action.removeprefix("operations."), params)
    if action not in ACTIONS:
        fail(
            422, "Action is not allowlisted; external or unknown-cost execution blocked"
        )
    if action == "network.check":
        exact(params, {"cidrs"})
        cidrs = params["cidrs"]
        if not isinstance(cidrs, list) or not 2 <= len(cidrs) <= 32:
            fail(422, "Provide 2–32 CIDRs")
        try:
            if any(not isinstance(c, str) or len(c) > 64 for c in cidrs):
                raise ValueError()
            return {"cidrs": [str(ipaddress.ip_network(c, strict=True)) for c in cidrs]}
        except ValueError:
            fail(422, "Invalid canonical network CIDR")
    if action == "artifact.digest":
        exact(params, {"content"})
        value = params["content"]
        if not isinstance(value, str) or len(value.encode()) > 65536:
            fail(422, "Artifact text exceeds 64 KiB")
        return {
            "sha256": hashlib.sha256(value.encode()).hexdigest(),
            "bytes": len(value.encode()),
        }
    if action == "catalog.register":
        exact(params, {"name", "owner", "repository", "lifecycle"})
        for field in ("name", "owner"):
            identifier(params[field])
        repo = params["repository"]
        if (
            not isinstance(repo, str)
            or not re.fullmatch(
                r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo
            )
            or len(repo) > 250
        ):
            fail(422, "Use a GitHub repository URL without credentials or query")
        if params["lifecycle"] not in ("experimental", "active", "retired"):
            fail(422, "Invalid lifecycle")
        return params
    exact(
        params,
        {
            "run_as_non_root",
            "read_only_root",
            "allow_privilege_escalation",
            "drop_all",
            "image",
        },
    )
    for key in (
        "run_as_non_root",
        "read_only_root",
        "allow_privilege_escalation",
        "drop_all",
    ):
        if type(params[key]) is not bool:
            fail(422, "Policy flags must be booleans")
    if not isinstance(params["image"], str) or len(params["image"]) > 300:
        fail(422, "Invalid image reference")
    return params


def effect(tx, actor, plan, params, key=None):
    action = plan["action"]
    from . import (
        dev_leases,
        durable,
        finance,
        network_security,
        operations,
        secret_rotation,
        topology,
    )

    if action == secret_rotation.ACTION:
        return secret_rotation.effect(tx, actor, key, params)
    if action in dev_leases.ACTIONS:
        return dev_leases.effect(tx, actor, key, action, params, plan)
    if action == "network.route.evaluate":
        return topology.proposal(params)
    if action in finance.ACTIONS:
        return finance.effect(tx, actor, key, action, params)
    if action == durable.ACTION:
        return durable.queue(tx, actor, key, params, plan)
    if action == "network.firewall.evaluate":
        return network_security.evaluate_firewall(params)
    if action == "operations.runbook.execute":
        return operations.execute_runbook(tx, actor, key, params, plan)
    if action in operations.ACTIONS:
        return operations.write(
            tx, actor, key, action.removeprefix("operations."), params
        )
    if action == "network.check":
        nets = list(map(ipaddress.ip_network, params["cidrs"]))
        overlaps = [
            [str(a), str(b)]
            for i, a in enumerate(nets)
            for b in nets[i + 1 :]
            if a.version == b.version and a.overlaps(b)
        ]
        return {"overlaps": overlaps, "valid": not overlaps}
    if action == "artifact.digest":
        return params
    if action == "policy.workload":
        violations = []
        for k in ("run_as_non_root", "read_only_root", "drop_all"):
            if not params[k]:
                violations.append(k)
        if params["allow_privilege_escalation"]:
            violations.append("allow_privilege_escalation")
        if not re.fullmatch(r"[a-zA-Z0-9._:/-]+@sha256:[a-f0-9]{64}", params["image"]):
            violations.append("image_digest_required")
        return {
            "allowed": not violations,
            "violations": violations,
            "scope": "submitted parameters; not admission/runtime evidence",
        }
    row = {"id": uuid.uuid4().hex, **params, "created": now()}
    if tx.one(
        "SELECT id FROM catalog WHERE tenant=? AND project=? AND name=?",
        (*scope(actor), row["name"]),
    ):
        fail(409, "Service name already registered")
    tx.execute(
        "INSERT INTO catalog VALUES (?,?,?,?,?,?,?,?)",
        (
            row["id"],
            *scope(actor),
            row["name"],
            row["owner"],
            row["repository"],
            row["lifecycle"],
            row["created"],
        ),
    )
    return row


def scope(actor):
    return actor["tenant"], actor["project"]


def plan_digest(plan):
    return sha(
        canon(
            {
                key: plan[key]
                for key in (
                    "id",
                    "tenant",
                    "project",
                    "requester",
                    "environment",
                    "action",
                    "parameters",
                    "cost_cents",
                    "expires",
                )
            }
        )
    )


class Governance:
    def __init__(self, db: DB, key: str):
        if not re.fullmatch(r"[a-fA-F0-9]{64}", key):
            raise ValueError("Audit key must be 32 random bytes encoded as hex")
        self.db = db
        self.key = bytes.fromhex(key)
        db.migrate()

    def audit(self, tx, actor, event, payload):
        tenant, project = scope(actor)
        prev = tx.one(
            "SELECT seq,signature FROM audit WHERE tenant=? AND project=? ORDER BY seq DESC LIMIT 1",
            (tenant, project),
        )
        row = {
            "tenant": tenant,
            "project": project,
            "seq": prev["seq"] + 1 if prev else 1,
            "actor": actor["id"],
            "event": event,
            "payload": canon(payload),
            "timestamp": now(),
            "previous": prev["signature"] if prev else "0" * 64,
        }
        sig = hmac.new(self.key, canon(row).encode(), hashlib.sha256).hexdigest()
        tx.execute("INSERT INTO audit VALUES (?,?,?,?,?,?,?,?,?)", (*row.values(), sig))

    def create_identity(self, tenant, project, name, role, password, lifetime=86400):
        for value in (tenant, project, name):
            identifier(value)
        if role not in ROLES or not 60 <= lifetime <= 86400:
            fail(422, "Invalid role or session lifetime")
        identity = {
            "id": uuid.uuid4().hex,
            "tenant": tenant,
            "project": project,
            "name": name,
            "role": role,
        }
        token = secrets.token_urlsafe(32)
        hashed = password_hash(password)
        with self.db.transaction() as tx:
            tx.set_scope(tenant, project)
            if tx.one(
                "SELECT id FROM identities WHERE tenant=? AND project=? AND name=?",
                (tenant, project, name),
            ):
                fail(409, "Identity already exists")
            tx.execute(
                "INSERT INTO identities(id,tenant,project,name,role,password_hash) VALUES(?,?,?,?,?,?)",
                (*identity.values(), hashed),
            )
            self.insert_session(tx, sha(token), identity, now() + lifetime)
            self.audit(tx, identity, "identity.created", {"role": role})
        return identity, token

    def renew_identity(self, tenant, project, name, role, password):
        """Trusted offline rotation; revoke all old session tokens."""
        with self.db.transaction() as tx:
            tx.set_scope(tenant, project)
            actor = tx.one(
                "SELECT * FROM identities WHERE tenant=? AND project=? AND name=?",
                (tenant, project, name),
            )
            if not actor or actor["revoked"] or actor["role"] != role:
                fail(403, "Identity not eligible for renewal")
            stored = actor["password_hash"]
            if not hmac.compare_digest(
                stored, password_hash(password, stored.split(":")[0])
            ):
                fail(403, "Invalid password")
            token = secrets.token_urlsafe(32)
            tx.execute("DELETE FROM sessions WHERE identity_id=?", (actor["id"],))
            self.insert_session(tx, sha(token), actor, now() + 86400)
            self.audit(tx, actor, "identity.session_rotated", {})
            return {
                k: actor[k] for k in ("id", "tenant", "project", "name", "role")
            }, token

    def insert_session(self, tx, digest, actor, expires, kind="issued"):
        if tx.pg:
            tx.execute(
                "INSERT INTO sessions(digest,identity_id,expires,tenant,project,kind) VALUES(?,?,?,?,?,?)",
                (digest, actor["id"], expires, *scope(actor), kind),
            )
        else:
            tx.execute(
                "INSERT INTO sessions(digest,identity_id,expires,kind) VALUES(?,?,?,?)",
                (digest, actor["id"], expires, kind),
            )

    def auth(self, tx, token, roles=None, step=False):
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            fail(401, "Authentication required")
        tx.auth_lookup(sha(token))
        actor = tx.one(
            "SELECT i.*,s.expires,s.stepped,s.kind AS session_kind,s.digest AS session_digest FROM identities i JOIN sessions s ON i.id=s.identity_id WHERE s.digest=?",
            (sha(token),),
        )
        if not actor or actor["revoked"] or actor["expires"] <= now():
            fail(401, "Invalid or expired session")
        if roles and actor["role"] not in roles:
            fail(403, "Role not authorized")
        if step and (not actor["stepped"] or now() - actor["stepped"] > 300):
            fail(403, "Recent password step-up required")
        tx.set_scope(*scope(actor))
        return actor

    def connect_browser(self, token):
        """Exchange an issued credential for an independently revocable browser session."""
        with self.db.transaction() as tx:
            actor = self.auth(tx, token)
            if actor["session_kind"] != "issued":
                fail(403, "An operator-issued session token is required")
            tx.execute(
                "DELETE FROM sessions WHERE identity_id=? AND kind='browser' AND expires<=?",
                (actor["id"], now()),
            )
            browser_token = secrets.token_urlsafe(32)
            expires = min(actor["expires"], now() + 3600)
            self.insert_session(tx, sha(browser_token), actor, expires, "browser")
            self.audit(tx, actor, "session.browser_connected", {})
            return {"token": browser_token, "expires": expires}

    def disconnect_browser(self, token):
        """Revoke only the active browser session, not the operator-issued credential."""
        with self.db.transaction() as tx:
            actor = self.auth(tx, token)
            if actor["session_kind"] != "browser":
                fail(403, "An active browser session is required")
            tx.execute(
                "DELETE FROM sessions WHERE digest=? AND identity_id=? AND kind='browser'",
                (actor["session_digest"], actor["id"]),
            )
            self.audit(tx, actor, "session.browser_disconnected", {})
            return {"revoked": True}

    def step_up(self, token, password):
        denied = False
        with self.db.transaction() as tx:
            actor = self.auth(tx, token)
            if actor["locked_until"] > now():
                fail(429, "Step-up temporarily locked")
            stored = actor["password_hash"]
            try:
                valid = hmac.compare_digest(
                    stored, password_hash(password, stored.split(":")[0])
                )
            except HTTPException:
                valid = False
            if not valid:
                failures = actor["failures"] + 1
                tx.execute(
                    "UPDATE identities SET failures=?,locked_until=? WHERE id=?",
                    (
                        0 if failures >= 5 else failures,
                        now() + 300 if failures >= 5 else 0,
                        actor["id"],
                    ),
                )
                tx.execute(
                    "UPDATE sessions SET stepped=0 WHERE identity_id=?", (actor["id"],)
                )
                self.audit(tx, actor, "step_up.denied", {})
                denied = True
            else:
                tx.execute(
                    "UPDATE identities SET failures=0,locked_until=0 WHERE id=?",
                    (actor["id"],),
                )
                tx.execute(
                    "UPDATE sessions SET stepped=? WHERE digest=?",
                    (now(), actor["session_digest"]),
                )
                self.audit(tx, actor, "step_up.granted", {})
        if denied:
            fail(401, "Invalid password")
        return {"valid_for_seconds": 300}

    def me(self, token):
        with self.db.transaction() as tx:
            actor = self.auth(tx, token)
            return {
                k: actor[k]
                for k in ("id", "tenant", "project", "name", "role", "expires")
            }

    def revoke(self, token, identity_id):
        with self.db.transaction() as tx:
            actor = self.auth(tx, token, {"admin"}, True)
            target = tx.one(
                "SELECT id FROM identities WHERE id=? AND tenant=? AND project=?",
                (identity_id, *scope(actor)),
            )
            if not target:
                fail(404, "Identity not found")
            tx.execute("UPDATE identities SET revoked=1 WHERE id=?", (identity_id,))
            tx.execute("DELETE FROM sessions WHERE identity_id=?", (identity_id,))
            tx.execute(
                "UPDATE plans SET status='cancelled' WHERE tenant=? AND project=? AND status IN ('pending','approved') AND (requester=? OR approver=?)",
                (*scope(actor), identity_id, identity_id),
            )
            self.audit(tx, actor, "identity.revoked", {"identity_id": identity_id})

    def budget(self, token, limit=None):
        with self.db.transaction() as tx:
            actor = self.auth(
                tx, token, {"admin"} if limit is not None else None, limit is not None
            )
            s = scope(actor)
            total = tx.one(
                "SELECT COALESCE(SUM(cost_cents),0) AS used FROM plans WHERE tenant=? AND project=? AND (status='executed' OR (status IN ('pending','approved') AND expires>?))",
                (*s, now()),
            )["used"]
            from .finance import committed

            total += committed(tx, actor, self.key)
            if limit is not None:
                if type(limit) is not int or not total <= limit <= 10**9:
                    fail(422, "Budget cannot be below committed cost")
                tx.execute(
                    "INSERT INTO budgets VALUES(?,?,?) ON CONFLICT(tenant,project) DO UPDATE SET limit_cents=excluded.limit_cents",
                    (*s, limit),
                )
                self.audit(tx, actor, "budget.set", {"limit_cents": limit})
            row = tx.one(
                "SELECT limit_cents FROM budgets WHERE tenant=? AND project=?", s
            )
            return {
                "limit_cents": row["limit_cents"] if row else None,
                "committed_cents": int(total),
            }

    def propose(self, token, environment, action, parameters):
        with self.db.transaction() as tx:
            actor = self.auth(tx, token, {"operator", "admin"})
            if environment not in ENVIRONMENTS:
                fail(422, "Invalid environment")
            if environment == "production":
                fail(403, "Production execution is disabled in this release")
            params = validate(action, parameters)
            budget = tx.one(
                "SELECT limit_cents FROM budgets WHERE tenant=? AND project=?",
                scope(actor),
            )
            if budget is None:
                fail(
                    409,
                    "An approved budget is required even for zero-cost local operations",
                )
            plan = {
                "id": uuid.uuid4().hex,
                "tenant": actor["tenant"],
                "project": actor["project"],
                "requester": actor["id"],
                "environment": environment,
                "action": action,
                "parameters": canon(params),
                "cost_cents": 0,
                "expires": now() + 900,
            }
            plan["digest"] = plan_digest(plan)
            tx.execute(
                "INSERT INTO plans(id,tenant,project,requester,environment,action,parameters,cost_cents,expires,digest,status,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (*plan.values(), "pending", now()),
            )
            self.audit(
                tx,
                actor,
                "plan.proposed",
                {"id": plan["id"], "digest": plan["digest"], "action": action},
            )
            return self.public_plan({**plan, "status": "pending"})

    def public_plan(self, plan):
        result = {
            k: v
            for k, v in plan.items()
            if k not in ("parameters", "approval_signature")
        }
        if result.get("result"):
            result["result"] = json.loads(result["result"])
        # Artifact input is not returned in plans or audit. Other action parameters
        # are reviewable; artifact review sees only its digest and byte count.
        params = json.loads(plan["parameters"])
        if plan["action"] == "artifact.digest":
            result["review"] = params
        else:
            result["review"] = params
        return result

    def find(self, tx, actor, pid):
        plan = tx.one(
            "SELECT * FROM plans WHERE id=? AND tenant=? AND project=?",
            (pid, *scope(actor)),
        )
        if not plan:
            fail(404, "Plan not found")
        if not hmac.compare_digest(plan["digest"], plan_digest(plan)):
            fail(409, "Plan integrity check failed")
        return plan

    def approval_signature(self, plan, approver, expires):
        data = canon(
            {
                "kind": "approval",
                "digest": plan["digest"],
                "approver": approver,
                "expires": expires,
            }
        )
        return hmac.new(self.key, data.encode(), hashlib.sha256).hexdigest()

    def transition(self, token, pid, verb, digest):
        with self.db.transaction() as tx:
            roles = (
                {"approver", "admin"} if verb == "approve" else {"operator", "admin"}
            )
            actor = self.auth(tx, token, roles, True)
            plan = self.find(tx, actor, pid)
            if not hmac.compare_digest(plan["digest"], digest):
                fail(409, "Approval digest does not match reviewed plan")
            if plan["expires"] <= now():
                fail(409, "Plan expired")
            if verb == "approve":
                if plan["status"] != "pending" or plan["requester"] == actor["id"]:
                    fail(409, "Independent approver and pending plan required")
                if plan["environment"] == "staging" and actor["role"] != "admin":
                    fail(403, "Staging requires independent administrator approval")
                expires = min(plan["expires"], now() + 300)
                signature = self.approval_signature(plan, actor["id"], expires)
                tx.execute(
                    "UPDATE plans SET status='approved',approver=?,approval_expires=?,approval_signature=? WHERE id=?",
                    (actor["id"], expires, signature, pid),
                )
            elif verb == "cancel":
                if plan["status"] not in ("pending", "approved") or (
                    actor["id"] != plan["requester"] and actor["role"] != "admin"
                ):
                    fail(409, "Plan cannot be cancelled")
                tx.execute("UPDATE plans SET status='cancelled' WHERE id=?", (pid,))
            elif verb == "execute":
                if (
                    plan["status"] != "approved"
                    or actor["id"] != plan["requester"]
                    or plan["approval_expires"] <= now()
                ):
                    fail(409, "Current independent approval and requester required")
                approver = tx.one(
                    "SELECT revoked,role FROM identities WHERE id=? AND tenant=? AND project=?",
                    (plan["approver"], *scope(actor)),
                )
                if (
                    not approver
                    or approver["revoked"]
                    or approver["role"] not in ("admin", "approver")
                    or plan["approver"] == actor["id"]
                    or (
                        plan["environment"] == "staging" and approver["role"] != "admin"
                    )
                ):
                    fail(403, "Approver no longer authorized")
                if not hmac.compare_digest(
                    plan["approval_signature"] or "",
                    self.approval_signature(
                        plan, plan["approver"], plan["approval_expires"]
                    ),
                ):
                    fail(409, "Approval integrity check failed")
                if (
                    plan["environment"] not in {"development", "staging"}
                    or plan["cost_cents"] != 0
                ):
                    fail(403, "Only zero-cost local actions are enabled")
                if not tx.one(
                    "SELECT limit_cents FROM budgets WHERE tenant=? AND project=?",
                    scope(actor),
                ):
                    fail(409, "Budget unavailable")
                params = json.loads(plan["parameters"])
                if plan["action"] == "artifact.digest":
                    exact(params, {"sha256", "bytes"})
                    if (
                        not re.fullmatch(r"[a-f0-9]{64}", params["sha256"])
                        or type(params["bytes"]) is not int
                        or not 0 <= params["bytes"] <= 65536
                    ):
                        fail(409, "Invalid artifact digest record")
                else:
                    params = validate(plan["action"], params)
                result = effect(tx, actor, plan, params, self.key)
                tx.execute(
                    "UPDATE plans SET status='executed',result=? WHERE id=?",
                    (canon(result), pid),
                )
            else:
                fail(422, "Unknown transition")
            self.audit(tx, actor, "plan." + verb, {"id": pid, "digest": digest})
            return self.public_plan(self.find(tx, actor, pid))

    def list_rows(self, token, kind):
        with self.db.transaction() as tx:
            actor = self.auth(tx, token)
            if kind == "plans":
                return [
                    self.public_plan(r)
                    for r in tx.all(
                        "SELECT * FROM plans WHERE tenant=? AND project=? ORDER BY created DESC,id LIMIT 200",
                        scope(actor),
                    )
                ]
            if kind == "catalog":
                return tx.all(
                    "SELECT * FROM catalog WHERE tenant=? AND project=? ORDER BY name LIMIT 200",
                    scope(actor),
                )
            if kind == "audit":
                rows = tx.all(
                    "SELECT * FROM audit WHERE tenant=? AND project=? ORDER BY seq",
                    scope(actor),
                )
                prev = "0" * 64
                valid = True
                for i, row in enumerate(rows, 1):
                    unsigned = {k: v for k, v in row.items() if k != "signature"}
                    expected = hmac.new(
                        self.key, canon(unsigned).encode(), hashlib.sha256
                    ).hexdigest()
                    if (
                        row["seq"] != i
                        or row["previous"] != prev
                        or not hmac.compare_digest(row["signature"], expected)
                    ):
                        valid = False
                    prev = row["signature"]
                return {
                    "valid": valid,
                    "count": len(rows),
                    "head": prev,
                    "events": rows[-200:],
                }
            fail(404, "Unknown resource")
