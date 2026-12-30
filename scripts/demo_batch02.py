"""Disposable actual local execution; emits evidence without credentials.

Requires installed Terraform, Ansible and cryptography. No cloud commands.
Run from repository root with PYTHONPATH=portal/forge-api.
"""
import json
import secrets
import tempfile
from pathlib import Path

from app.governance import Governance
from app.infra_jobs import Jobs
from app.store import DB


def main():
    with tempfile.TemporaryDirectory(prefix="forge-batch02-") as temp:
        root=Path(temp)
        g=Governance(DB("sqlite:///"+str(root/"demo.db")),secrets.token_hex(32))
        password=secrets.token_urlsafe(24)
        tokens={}
        for role in ["admin","operator","approver"]:
            _,tokens[role]=g.create_identity("synthetic","batch02",role,role,password)
            g.step_up(tokens[role],password)
        g.budget(tokens["admin"],0)
        jobs=Jobs(g,root/"infra")
        evidence=[]
        def run(action,params,workspace="local"):
            job=jobs.create(tokens["operator"],workspace,action,params)
            if job["status"]=="pending":
                jobs.transition(tokens["approver"],job["id"],"approve",job["digest"])
                jobs.transition(tokens["operator"],job["id"],"queue",job["digest"])
            assert jobs.run_once()==job["id"]
            record=next(r for r in jobs.list(tokens["operator"]) if r["id"]==job["id"])
            if record["status"]!="succeeded":
                raise RuntimeError(record["error"])
            evidence.append({k:record[k] for k in ("id","workspace","action","status","digest","cost_cents","result")})
            return record
        plan=run("terraform.plan",{"resources":{"example":"disposable synthetic value"}})
        run("terraform.apply",{"source_id":plan["id"]})
        update=run("terraform.plan",{"resources":{"example":"updated synthetic value"}})
        assert update["result"]["changes"][0]["actions"]==["update"]
        run("terraform.apply",{"source_id":update["id"]})
        backup=run("terraform.backup",{})
        run("terraform.restore",{"source_id":backup["id"]},"restored")
        original=json.loads((root/"infra/synthetic/batch02/local/terraform.tfstate").read_text())
        recovered=json.loads((root/"infra/synthetic/batch02/restored/terraform.tfstate").read_text())
        assert original["resources"]==recovered["resources"]
        check=run("ansible.check",{"content":"synthetic configuration"},"config")
        run("ansible.apply",{"source_id":check["id"]},"config")
        repeat=run("ansible.check",{"content":"synthetic configuration"},"config")
        assert repeat["result"]["changes"]==0
        # Deliberately change only the disposable managed file outside Ansible.
        managed=root/"infra/synthetic/batch02/config/managed.txt"
        managed.write_text("deliberate local drift")
        drift=run("ansible.check",{"content":"synthetic configuration"},"config")
        assert drift["result"]["changes"]==1
        run("ansible.apply",{"source_id":drift["id"]},"config")
        assert managed.read_text()=="synthetic configuration"
        print(json.dumps({"environment":"disposable local synthetic workload","jobs":evidence,"audit_valid":g.list_rows(tokens["operator"],"audit")["valid"]},indent=2))


if __name__=="__main__":
    main()
