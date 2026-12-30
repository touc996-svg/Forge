"""Per-capability traceability audit; test linkage is not automatic acceptance."""
import argparse
import json
from pathlib import Path
from xml.etree import ElementTree

def caps(registry):
    return [c for d in registry["domains"] for f in d["features"] for c in f["capabilities"]]

def junit(path):
    results={}
    for case in ElementTree.parse(path).iter("testcase"):
        state=next((key for key in ("failure","error","skipped") if case.find(key) is not None),"passed")
        results[(case.get("classname"),case.get("name"))]=state
    return results

def audit(baseline,current,root,reports):
    old,new=caps(baseline),caps(current)
    if [(c["id"],c["name"],c["feature"],c["domain"]) for c in old] != [(c["id"],c["name"],c["feature"],c["domain"]) for c in new]:
        raise ValueError("Immutable capabilities changed")
    a={name:junit(path) for name,path in reports.items()}
    out=[]
    for before,after in zip(old,new,strict=True):
        if before["status"] not in {"implemented_unverified","specified","blocked_external"}:
            continue
        observed=[]
        for ref in after["tests"]:
            file,_,name=ref.partition("::")
            classname=Path(file).stem
            observed.append({"test":ref,"source_exists":(root/file).is_file(),
                "results":{suite:next((state for (cls,n),state in cases.items() if cls.split(".")[-1]==classname and n==name),"not_observed") for suite,cases in a.items()}})
        out.append({"id":before["id"],"capability":before["name"],"prior_status":before["status"],"current_status":after["status"],
                    "implementation_files":[{"path":p,"exists":(root/p).is_file()} for p in after["implementation_files"]],
                    "acceptance_criteria":after["acceptance_criteria"],"linked_fresh_test_results":observed,
                    "remaining_limitations":after["known_limitations"],"external_dependencies":after["external_dependencies"],
                    "decision":"Scoped local acceptance with explicit evidence" if after["status"]=="local_acceptance_passed" else "Not individually accepted; linked tests alone do not close the stated limitation"})
    return {"scope":"Traceability audit of every previously unaccepted capability; does not treat synthetic/provider fixtures, absent runtime or partial coverage as acceptance.",
            "reviewed":len(out),"prior_unverified":sum(r["prior_status"]=="implemented_unverified" for r in out),
            "prior_specified":sum(r["prior_status"]=="specified" for r in out),"prior_external":sum(r["prior_status"]=="blocked_external" for r in out),
            "rows":out}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--baseline",type=Path,required=True);p.add_argument("--registry",type=Path,required=True)
    p.add_argument("--sqlite",type=Path,required=True);p.add_argument("--postgres",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();root=Path(__file__).resolve().parents[1]
    report=audit(json.loads(a.baseline.read_text()),json.loads(a.registry.read_text()),root,{"sqlite":a.sqlite,"postgres":a.postgres})
    a.output.write_text(json.dumps(report,indent=2)+"\n")
