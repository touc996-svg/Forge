"""Durable approval-bound infrastructure jobs; single trusted worker host."""

import fcntl
import hashlib
import hmac
import json
import os
import re
import uuid
from contextlib import ExitStack
from pathlib import Path

from . import (
    backup_policy,
    billing_read,
    cloud_read,
    container_runtime,
    infra_local,
    infra_modules,
    ingress_control,
    provider_actions,
    remediation,
    terraform_policy,
)
from .governance import canon, exact, fail, identifier, now, scope, sha
from .infra_runner import Cancelled, InfraError, Runner
from .infra_vault import Vault

READ = {
    "terraform.plan",
    "terraform.backup",
    "ansible.check",
    "cloud.discover",
    "container.inspect",
    "ingress.review",
    "provider.review",
    "billing.discover",
}
MUTATIONS = {
    "terraform.apply": "terraform.plan",
    "terraform.remediate": "terraform.plan",
    "terraform.restore": "terraform.backup",
    "ansible.apply": "ansible.check",
    "ingress.apply": "ingress.review",
    "container.start": "container.inspect",
    "container.stop": "container.inspect",
    "container.optimize": "container.inspect",
    **{a: "provider.review" for a in provider_actions.MUTATIONS},
}
TERMINAL = {"succeeded", "failed", "cancelled", "interrupted"}
IMMUTABLE = (
    "id",
    "tenant",
    "project",
    "workspace",
    "action",
    "parameters",
    "requester",
    "source_id",
    "cost_cents",
    "created",
    "expires",
)


def digest(row):
    return sha(canon({k: row[k] for k in IMMUTABLE}))


class Jobs:
    def __init__(self, governance, root):
        self.g = governance
        root = Path(root).absolute()
        if root.is_symlink():
            raise InfraError("Unsafe infrastructure root")
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if root.stat().st_mode & 0o077:
            raise InfraError("Infrastructure root must be private")
        self.root = root.resolve()

    def sign(self, value):
        return hmac.new(self.g.key, canon(value).encode(), hashlib.sha256).hexdigest()

    def valid(self, row):
        return hmac.compare_digest(row["digest"], digest(row)) and hmac.compare_digest(
            row["request_signature"], self.sign({"request": row["digest"]})
        )

    def approval(self, row):
        return self.sign(
            {
                "approval": row["digest"],
                "approver": row["approver"],
                "expires": row["approval_expires"],
            }
        )

    def scoped(self, tx, actor, jid):
        row = tx.one(
            "SELECT * FROM infra_jobs WHERE tenant=? AND project=? AND id=?",
            (*scope(actor), jid),
        )
        if not row:
            fail(404, "Infrastructure job not found")
        if not self.valid(row):
            fail(409, "Infrastructure request integrity failed")
        return row

    def result(self, row):
        if (
            not row
            or row["status"] != "succeeded"
            or not self.valid(row)
            or not row["result"]
            or not hmac.compare_digest(
                row["result_signature"] or "",
                self.sign({"job": row["digest"], "result": row["result"]}),
            )
        ):
            fail(409, "Source job not successful or result integrity failed")
        return json.loads(row["result"])

    def public(self, row):
        visible = {
            k: v
            for k, v in row.items()
            if k
            not in {
                "request_signature",
                "approval_signature",
                "result_signature",
                "claimed_by",
                "parameters",
                "result",
            }
        }
        params = json.loads(row["parameters"])
        if row["action"] == "ansible.check":
            params = {"content_digest": sha(params["content"])}
        visible["review"] = params
        visible["result"] = self.result(row) if row["status"] == "succeeded" else None
        return visible

    def budget(self, tx, row):
        if row["cost_cents"] != 0 or not tx.one(
            "SELECT limit_cents FROM budgets WHERE tenant=? AND project=?", scope(row)
        ):
            fail(409, "Approved zero-cost budget required")
        # Paid or unknown-cost actions are not representable by this worker.
        # Existing budget reservations remain unchanged.

    def create(self, token, workspace, action, parameters):
        identifier(workspace)
        if action not in READ and action not in MUTATIONS:
            fail(
                422,
                "Only registered zero-cost local jobs or verified read-only discovery are allowed",
            )
        with self.g.db.transaction() as tx:
            actor = self.g.auth(tx, token, {"operator", "admin"})
            source_id = None
            if action == "terraform.plan":
                if set(parameters) == {"resources"}:
                    infra_local.resources(parameters["resources"])
                else:
                    exact(parameters, {"name", "version", "inputs"})
                    module = infra_modules.get_module(
                        tx, actor, parameters["name"], parameters["version"]
                    )
                    interface = json.loads(module["definition"])["variables"]
                    values = infra_local.resources(parameters["inputs"])
                    if set(values) != set(interface):
                        fail(422, "Module inputs do not match pinned interface")
                    parameters = {**parameters, "module_digest": module["digest"]}
            elif action == "ansible.check":
                exact(parameters, {"content"})
                if (
                    not isinstance(parameters["content"], str)
                    or len(parameters["content"].encode()) > 8192
                ):
                    fail(422, "Provide at most 8 KiB of non-secret configuration")
            elif action == "terraform.backup":
                exact(parameters, set())
            elif action == "provider.review":
                exact(parameters, {"profile"})
                p = provider_actions.resolve(actor, identifier(parameters["profile"]))
                parameters = {"profile": p["name"], "profile_digest": sha(canon(p))}
            elif action == "billing.discover":
                exact(parameters, {"profile", "start", "end"})
                p = billing_read.resolve(actor, identifier(parameters["profile"]))
                start, end = billing_read.interval(
                    parameters["start"], parameters["end"]
                )
                parameters = {
                    "profile": p["name"],
                    "profile_digest": sha(canon(p)),
                    "start": start,
                    "end": end,
                }
            elif action == "ingress.review":
                exact(parameters, {"profile"})
                name = identifier(parameters["profile"])
                p = ingress_control.profiles(*scope(actor)).get(name)
                if not p:
                    fail(403, "Local ingress profile not authorized")
                ingress_control.validate(p)
                parameters = {"profile": name, "profile_digest": sha(canon(p))}
            elif action == "container.inspect":
                exact(parameters, {"profile"})
                name = identifier(parameters["profile"])
                p = container_runtime.profiles(*scope(actor)).get(name)
                if not p:
                    fail(403, "No approved local container profile")
                parameters = {"profile": name, "profile_digest": sha(canon(p))}
            elif action == "cloud.discover":
                exact(parameters, {"profile"})
                name = identifier(parameters["profile"])
                p = cloud_read.profiles(*scope(actor)).get(name)
                if not p:
                    fail(403, "No approved zero-cost read-only cloud profile")
                cloud_read.validate_profile(p)
                # Bind scope configuration (not credentials) to request.
                parameters = {"profile": name, "profile_digest": sha(canon(p))}
            else:
                exact(
                    parameters,
                    {"source_id", "container_id"}
                    if action in container_runtime.MUTATIONS
                    else {"source_id", "container_id", "nano_cpus"}
                    if action == "container.optimize"
                    else {"source_id"},
                )
                container_id = parameters.get("container_id")
                requested_cpus = parameters.get("nano_cpus")
                source_id = parameters["source_id"]
                if not isinstance(source_id, str) or not re.fullmatch(
                    r"[a-f0-9]{32}", source_id
                ):
                    fail(422, "Invalid source job")
                source = self.scoped(tx, actor, source_id)
                data = self.result(source)
                if source["action"] != MUTATIONS[action] or (
                    action != "terraform.restore" and source["workspace"] != workspace
                ):
                    fail(409, "Source job type or workspace mismatch")
                if action == "terraform.restore" and source["workspace"] == workspace:
                    fail(409, "Recovery requires a different workspace")
                if action in {"terraform.apply", "terraform.remediate"}:
                    terraform_policy.require_current(
                        tx, actor, self.g.key, workspace, data
                    )
                if (
                    action == "terraform.restore"
                    and not backup_policy.eligible(self, tx, source, data)["eligible"]
                ):
                    fail(409, "Backup is expired, missing or failed authentication")
                if action == "terraform.remediate":
                    reviewed_remediation = remediation.review(self, tx, source)
                # Bind concrete reviewed result, including saved plan/state checksums.
                parameters = {
                    "source_id": source_id,
                    "source_result_digest": sha(canon(data)),
                }
                if action in provider_actions.MUTATIONS and (
                    data.get("action") != action
                    or tx.one(
                        "SELECT id FROM infra_jobs WHERE tenant=? AND project=? AND source_id=? AND action=?",
                        (*scope(actor), source_id, action),
                    )
                ):
                    fail(409, "Provider review already used or action mismatch")
                if (
                    action in container_runtime.MUTATIONS
                    or action == "container.optimize"
                ):
                    if not isinstance(container_id, str) or not any(
                        r["id"] == container_id for r in data["containers"]
                    ):
                        fail(404, "Container not in reviewed inventory")
                    parameters["container_id"] = container_id
                    if action == "container.optimize":
                        target = next(
                            r for r in data["containers"] if r["id"] == container_id
                        )
                        container_runtime.validate_optimization(target, requested_cpus)
                        parameters["nano_cpus"] = requested_cpus
                if action == "terraform.remediate":
                    parameters["remediation"] = reviewed_remediation
            row = {
                "id": uuid.uuid4().hex,
                "tenant": actor["tenant"],
                "project": actor["project"],
                "workspace": workspace,
                "action": action,
                "parameters": canon(parameters),
                "requester": actor["id"],
                "source_id": source_id,
                "cost_cents": 0,
                "created": now(),
                "expires": now() + 900,
            }
            self.budget(tx, row)
            row["digest"] = digest(row)
            row["request_signature"] = self.sign({"request": row["digest"]})
            row["status"] = "pending" if action in MUTATIONS else "queued"
            tx.execute(
                "INSERT INTO infra_jobs(id,tenant,project,workspace,action,parameters,requester,source_id,cost_cents,created,expires,digest,request_signature,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                tuple(row.values()),
            )
            self.g.audit(
                tx,
                actor,
                "infra.requested",
                {"id": row["id"], "action": action, "digest": row["digest"]},
            )
            return self.public(self.scoped(tx, actor, row["id"]))

    def authorize(self, tx, row, check_expiry=True):
        if not self.valid(row):
            fail(409, "Infrastructure job signature invalid")
        if check_expiry and row["expires"] <= now():
            fail(409, "Infrastructure request expired")
        self.budget(tx, row)
        req = tx.one(
            "SELECT * FROM identities WHERE id=? AND tenant=? AND project=?",
            (row["requester"], *scope(row)),
        )
        if not req or req["revoked"] or req["role"] not in {"operator", "admin"}:
            fail(403, "Requester no longer authorized")
        if row["action"] in MUTATIONS:
            if (
                not row["approval_expires"]
                or (check_expiry and row["approval_expires"] <= now())
                or row["requester"] == row["approver"]
                or not hmac.compare_digest(
                    row["approval_signature"] or "", self.approval(row)
                )
            ):
                fail(409, "Current independent approval required")
            approver = tx.one(
                "SELECT * FROM identities WHERE id=? AND tenant=? AND project=?",
                (row["approver"], *scope(row)),
            )
            if (
                not approver
                or approver["revoked"]
                or approver["role"] not in {"admin", "approver"}
            ):
                fail(403, "Approver no longer authorized")
        if row["action"] in {"terraform.apply", "terraform.remediate"}:
            source = self.scoped(tx, row, row["source_id"])
            result = self.result(source)
            if (
                sha(canon(result))
                != json.loads(row["parameters"])["source_result_digest"]
            ):
                fail(409, "Reviewed source result changed")
            terraform_policy.require_current(
                tx, row, self.g.key, row["workspace"], result
            )
            if row["action"] == "terraform.remediate":
                reviewed = remediation.review(self, tx, source)
                if reviewed != json.loads(row["parameters"])["remediation"]:
                    fail(409, "Remediation review changed")
                if reviewed["risk"] == "high" and approver["role"] != "admin":
                    fail(
                        403,
                        "Destructive remediation requires independent admin approval",
                    )
        if row["action"] == "terraform.restore":
            source = self.scoped(tx, row, row["source_id"])
            result = self.result(source)
            if (
                sha(canon(result))
                != json.loads(row["parameters"])["source_result_digest"]
            ):
                fail(409, "Reviewed source result changed")
            if not backup_policy.eligible(self, tx, source, result)["eligible"]:
                fail(409, "Backup is expired, missing or failed authentication")
        return req

    def transition(self, token, jid, verb, review_digest):
        with self.g.db.transaction() as tx:
            actor = self.g.auth(
                tx,
                token,
                {"admin", "approver"} if verb == "approve" else {"admin", "operator"},
                True,
            )
            row = self.scoped(tx, actor, jid)
            if not hmac.compare_digest(row["digest"], review_digest):
                fail(409, "Review digest mismatch")
            if verb == "approve":
                if (
                    row["status"] != "pending"
                    or row["action"] not in MUTATIONS
                    or row["requester"] == actor["id"]
                    or row["expires"] <= now()
                ):
                    fail(409, "Independent approval of pending job required")
                if row["action"] == "terraform.remediate":
                    source = self.scoped(tx, row, row["source_id"])
                    reviewed = remediation.review(self, tx, source)
                    if reviewed != json.loads(row["parameters"])["remediation"]:
                        fail(409, "Remediation review changed")
                    if reviewed["risk"] == "high" and actor["role"] != "admin":
                        fail(
                            403,
                            "Destructive remediation requires independent admin approval",
                        )
                row.update(
                    approver=actor["id"],
                    approval_expires=min(row["expires"], now() + 300),
                )
                tx.execute(
                    "UPDATE infra_jobs SET status='approved',approver=?,approval_expires=?,approval_signature=? WHERE id=?",
                    (row["approver"], row["approval_expires"], self.approval(row), jid),
                )
            elif verb == "queue":
                if row["status"] != "approved" or row["requester"] != actor["id"]:
                    fail(409, "Only requester may queue an approved job")
                self.authorize(tx, row)
                tx.execute("UPDATE infra_jobs SET status='queued' WHERE id=?", (jid,))
            elif verb == "cancel":
                if row["status"] in TERMINAL or (
                    row["requester"] != actor["id"] and actor["role"] != "admin"
                ):
                    fail(409, "Job cannot be cancelled")
                if row["status"] == "running":
                    tx.execute(
                        "UPDATE infra_jobs SET cancel_requested=1 WHERE id=?", (jid,)
                    )
                else:
                    tx.execute(
                        "UPDATE infra_jobs SET status='cancelled',finished=? WHERE id=?",
                        (now(), jid),
                    )
            else:
                fail(422, "Unknown job transition")
            self.g.audit(
                tx, actor, "infra." + verb, {"id": jid, "digest": review_digest}
            )
            return self.public(self.scoped(tx, actor, jid))

    def list(self, token):
        with self.g.db.transaction() as tx:
            actor = self.g.auth(tx, token)
            return [
                self.public(r)
                for r in tx.all(
                    "SELECT * FROM infra_jobs WHERE tenant=? AND project=? ORDER BY created DESC,id DESC LIMIT 100",
                    scope(actor),
                )
            ]

    def inventory(self, token, query=""):
        with self.g.db.transaction() as tx:
            actor = self.g.auth(tx, token)
            rows = tx.all(
                "SELECT * FROM infra_jobs WHERE tenant=? AND project=? AND action='cloud.discover' AND status='succeeded' ORDER BY finished DESC,id DESC LIMIT 200",
                scope(actor),
            )
            history = {}
            for row in rows:
                data = self.result(row)
                key = (data["provider"], data["profile"], data.get("profile_digest"))
                if len(history.setdefault(key, [])) < 2:
                    history[key].append((row, data))
            snapshots = []
            for key, versions in history.items():
                row, data = versions[0]
                resources = data["resources"]
                if query:
                    resources = [
                        r for r in resources if query.lower() in canon(r).lower()
                    ]
                snapshots.append(
                    {
                        "provider": key[0],
                        "profile": key[1],
                        "snapshot_id": row["id"],
                        "observed_at": row["finished"],
                        "resources": resources,
                        "drift": cloud_read.compare(
                            versions[1][1]["resources"], data["resources"]
                        )
                        if len(versions) > 1
                        else None,
                    }
                )
            return snapshots

    def available_profiles(self, token):
        with self.g.db.transaction() as tx:
            actor = self.g.auth(tx, token)
            return [
                {"name": name, "provider": p["provider"]}
                for name, p in cloud_read.profiles(*scope(actor)).items()
            ]

    def workspace(self, row, workspace=None):
        path = self.root
        for part in (*scope(row), workspace or row["workspace"]):
            identifier(part)
            path = path / part
            if path.is_symlink():
                raise InfraError("Unsafe infrastructure path")
            path.mkdir(mode=0o700, exist_ok=True)
            if path.stat().st_mode & 0o077:
                raise InfraError("Workspace must be private")
        return path

    def recover(self):
        with self.g.db.transaction() as tx:
            # Running jobs must never blindly replay a possibly committed mutation.
            tx.worker_scan(True)
            stale = tx.all(
                "SELECT id,tenant,project,requester FROM infra_jobs WHERE status='running' AND heartbeat<?",
                (now() - 180,),
            )
            tx.worker_scan(False)
            for row in stale:
                tx.set_scope(*scope(row))
                tx.execute(
                    "UPDATE infra_jobs SET status='interrupted',error='Worker lease expired; inspect state and submit a fresh plan',finished=? WHERE id=?",
                    (now(), row["id"]),
                )
                self.g.audit(
                    tx,
                    {
                        "id": row["requester"],
                        "tenant": row["tenant"],
                        "project": row["project"],
                    },
                    "infra.interrupted",
                    {"id": row["id"]},
                )
            return len(stale)

    def claim(self, worker):
        with self.g.db.transaction() as tx:
            tx.worker_scan(True)
            candidate = tx.one(
                "SELECT id,tenant,project FROM infra_jobs WHERE status='queued' ORDER BY created,id LIMIT 1"
            )
            tx.worker_scan(False)
            if not candidate:
                return None
            tx.set_scope(*scope(candidate))
            row = tx.one(
                "SELECT * FROM infra_jobs WHERE id=? AND status='queued'",
                (candidate["id"],),
            )
            if not row:
                return None
            try:
                self.authorize(tx, row)
            except Exception:  # noqa: BLE001 - never log raw provider/DB errors
                tx.execute(
                    "UPDATE infra_jobs SET status='failed',error='Authorization or budget no longer valid',finished=? WHERE id=?",
                    (now(), row["id"]),
                )
                return None
            tx.execute(
                "UPDATE infra_jobs SET status='running',claimed_by=?,heartbeat=? WHERE id=?",
                (worker, now(), row["id"]),
            )
            return {**row, "claimed_by": worker, "status": "running"}

    def poll(self, row):
        with self.g.db.transaction() as tx:
            tx.set_scope(*scope(row))
            live = tx.one("SELECT * FROM infra_jobs WHERE id=?", (row["id"],))
            if (
                not live
                or live["status"] != "running"
                or live["claimed_by"] != row["claimed_by"]
                or live["cancel_requested"]
            ):
                return True
            try:
                self.authorize(tx, live, check_expiry=False)
            except Exception:  # noqa: BLE001
                return True
            if live["digest"] != row["digest"]:
                return True
            tx.execute(
                "UPDATE infra_jobs SET heartbeat=? WHERE id=?", (now(), row["id"])
            )
            return False

    def source(self, row):
        with self.g.db.transaction() as tx:
            tx.set_scope(*scope(row))
            src = self.scoped(tx, row, row["source_id"])
            result = self.result(src)
            if (
                sha(canon(result))
                != json.loads(row["parameters"])["source_result_digest"]
            ):
                raise InfraError("Reviewed source result changed")
            return {**src, "result": result}

    def run_once(self, worker=None, timeout=120):
        self.recover()
        row = self.claim(worker or uuid.uuid4().hex)
        if not row:
            return None
        status, error, result = "failed", None, None
        lock = None
        backup_lock = None
        try:
            cwd = self.workspace(row)
            lock = os.open(cwd / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            params = json.loads(row["parameters"])
            action = row["action"]
            with ExitStack() as stack:
                runtime = (
                    stack.enter_context(Vault(cwd, self.g.key, row))
                    if action.startswith("terraform.")
                    else cwd
                )
                runner = Runner(runtime, lambda: self.poll(row), lock, timeout=timeout)
                if action == "terraform.plan":
                    result = infra_local.tf_plan(runner, row, params)
                    with self.g.db.transaction() as tx:
                        policy = terraform_policy.current(
                            tx, row, self.g.key, row["workspace"]
                        )
                        result["policy_decision"] = terraform_policy.evaluate(
                            result, policy
                        )
                elif action == "terraform.backup":
                    result = infra_local.tf_backup(runner, row, self.g.key)
                elif action == "ansible.check":
                    result = infra_local.ansible_check(runner, row, params)
                elif action in {"ingress.review", "ingress.apply"}:
                    reviewed = (
                        self.source(row)["result"]
                        if action == "ingress.apply"
                        else params
                    )
                    p = ingress_control.profiles(*scope(row)).get(reviewed["profile"])
                    if not p or sha(canon(p)) != reviewed["profile_digest"]:
                        raise InfraError("Local ingress authorization changed")
                    if action == "ingress.review":
                        result = ingress_control.review(p)
                    else:
                        # Runner's bookkeeping is appended to the reviewed source receipt.
                        result = ingress_control.apply(
                            p,
                            {k: v for k, v in reviewed.items() if k != "steps"},
                            lambda: self.poll(row),
                        )
                elif action == "provider.review":
                    p = provider_actions.resolve(
                        row, params["profile"], params["profile_digest"]
                    )
                    result = provider_actions.review(p)
                elif action in provider_actions.MUTATIONS:
                    reviewed = self.source(row)["result"]
                    p = provider_actions.resolve(
                        row, reviewed["profile"], reviewed["profile_digest"]
                    )
                    result = provider_actions.execute(
                        p,
                        {k: v for k, v in reviewed.items() if k != "steps"},
                        lambda: self.poll(row),
                    )
                elif action == "billing.discover":
                    p = billing_read.resolve(
                        row, params["profile"], params["profile_digest"]
                    )
                    result = billing_read.discover(p, params["start"], params["end"])
                elif action == "container.inspect":
                    p = container_runtime.resolve(
                        *scope(row), params["profile"], params["profile_digest"]
                    )
                    result = container_runtime.read(runner, p)
                elif (
                    action in container_runtime.MUTATIONS
                    or action == "container.optimize"
                ):
                    reviewed = self.source(row)["result"]
                    p = container_runtime.resolve(
                        *scope(row), reviewed["profile"], reviewed["profile_digest"]
                    )
                    cid = params["container_id"]
                    before = next(
                        (r for r in reviewed["containers"] if r["id"] == cid), None
                    )
                    if not before:
                        raise InfraError("Reviewed container missing")
                    if action == "container.optimize":
                        result = container_runtime.optimize(
                            runner, p, cid, before, params["nano_cpus"]
                        )
                    else:
                        result = container_runtime.change(
                            runner, p, cid, before, action.split(".")[1]
                        )
                elif action == "cloud.discover":
                    p = cloud_read.profiles(*scope(row)).get(params["profile"])
                    if not p or sha(canon(p)) != params["profile_digest"]:
                        raise InfraError("Cloud authorization scope changed")
                    result = cloud_read.inventory(runner, p)
                    result["profile_digest"] = params["profile_digest"]
                elif action in {"terraform.apply", "terraform.remediate"}:
                    result = infra_local.tf_apply(runner, self.source(row))
                    if action == "terraform.remediate":
                        result["verification"] = infra_local.verify_convergence(runner)
                        result["remediation"] = params["remediation"]
                elif action == "ansible.apply":
                    result = infra_local.ansible_apply(runner, self.source(row))
                elif action == "terraform.restore":
                    source = self.source(row)
                    backup = self.workspace(row, source["workspace"])
                    backup_lock = os.open(
                        backup / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
                    )
                    fcntl.flock(backup_lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    result = infra_local.tf_restore(runner, source, backup, self.g.key)
                else:
                    raise InfraError("Action is not registered")
            result["steps"] = runner.steps
            if self.poll(row):
                raise Cancelled("Cancellation or authorization withdrawal observed")
            status = "succeeded"
        except Cancelled:
            status, error = (
                "cancelled",
                "Cancellation or authorization withdrawal observed; inspect any mutation effects",
            )
        except InfraError as exc:
            error = str(exc)
        except BlockingIOError:
            error = "Workspace locked by another execution"
        except Exception:  # noqa: BLE001 - do not expose raw process, credential or file errors
            error = (
                "Infrastructure execution failed; inspect trusted worker diagnostics"
            )
        finally:
            if backup_lock is not None:
                os.close(backup_lock)
            if lock is not None:
                os.close(lock)
        with self.g.db.transaction() as tx:
            tx.set_scope(*scope(row))
            payload = canon(result) if status == "succeeded" else None
            signature = (
                self.sign({"job": row["digest"], "result": payload})
                if payload
                else None
            )
            live = tx.one("SELECT * FROM infra_jobs WHERE id=?", (row["id"],))
            if live and live["cancel_requested"] and status == "succeeded":
                status, error, payload, signature = (
                    "interrupted",
                    "Cancellation raced with completed effect; inspect state",
                    None,
                    None,
                )
            if (
                live
                and live["status"] == "running"
                and live["claimed_by"] == row["claimed_by"]
            ):
                tx.execute(
                    "UPDATE infra_jobs SET status=?,result=?,result_signature=?,error=?,finished=? WHERE id=?",
                    (status, payload, signature, error, now(), row["id"]),
                )
                self.g.audit(
                    tx,
                    {
                        "id": row["requester"],
                        "tenant": row["tenant"],
                        "project": row["project"],
                    },
                    "infra." + status,
                    {"id": row["id"]},
                )
        return row["id"]
