"""Version, review and restore digest-pinned declarations in a disposable Git repo.

No remotes, credentials, hooks, network commands or production deployments.
An actual cluster observation remains a separate acceptance requirement.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

HEX=re.compile(r"[a-f0-9]{40}$")
NAME=re.compile(r"[a-z][a-z0-9-]{0,49}$")
IMAGE=re.compile(r"[a-z0-9._:/-]+@sha256:[a-f0-9]{64}$")


def git(repo,*args):
    env={"PATH":os.defpath,"LANG":"C.UTF-8","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
         "GIT_AUTHOR_NAME":"FORGE local","GIT_AUTHOR_EMAIL":"forge-local@invalid",
         "GIT_COMMITTER_NAME":"FORGE local","GIT_COMMITTER_EMAIL":"forge-local@invalid"}
    return subprocess.check_output(["git","-c","core.hooksPath=/dev/null","-C",str(repo),*args],
                                   env=env,stderr=subprocess.DEVNULL,timeout=10).decode()


def check_repo(repo):
    if not re.fullmatch(r"forge_gitops_[a-z0-9_]{1,40}",repo.name) or repo.is_symlink():
        raise ValueError("Only disposable forge_gitops_* repositories are supported")
    if any(path.is_symlink() for path in repo.rglob("*")):
        raise ValueError("Symlinks are prohibited in disposable repositories")


def init(repo):
    check_repo(repo)
    repo.mkdir(mode=0o700)
    git(repo,"init","-b","main")
    git(repo,"commit","--allow-empty","-m","FORGE disposable declaration baseline")
    return git(repo,"rev-parse","HEAD").strip()


def head(repo,expected):
    check_repo(repo)
    if not HEX.fullmatch(expected) or git(repo,"rev-parse","HEAD").strip()!=expected:
        raise ValueError("Stale expected Git revision")
    if git(repo,"status","--porcelain") or git(repo,"remote"):
        raise ValueError("Repository must be clean and have no remotes")


def manifest(service,environment,image,replicas):
    if not NAME.fullmatch(service) or environment not in ("development","staging") or not IMAGE.fullmatch(image) or len(image)>250 or type(replicas) is not int or not 1<=replicas<=20:
        raise ValueError("Invalid declaration")
    labels={"app":service}
    return {"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":service,"namespace":environment},
            "spec":{"replicas":replicas,"selector":{"matchLabels":labels},"template":{"metadata":{"labels":labels},
            "spec":{"automountServiceAccountToken":False,"securityContext":{"runAsNonRoot":True,"runAsUser":10001,"seccompProfile":{"type":"RuntimeDefault"}},
            "containers":[{"name":service,"image":image,"securityContext":{"runAsNonRoot":True,"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}},
                           "resources":{"requests":{"cpu":"100m","memory":"128Mi"},"limits":{"cpu":"500m","memory":"256Mi"}}}]}}}}


def file_for(service,environment):
    if not NAME.fullmatch(service) or environment not in ("development","staging"):
        raise ValueError("Invalid declaration path")
    return f"{environment}/{service}.json"


def save(repo,relative,payload,message,expected):
    target=repo/relative
    target.parent.mkdir(mode=0o700,exist_ok=True)
    if target.is_file() and target.read_bytes()==payload:
        raise ValueError("No declaration change")
    target.write_bytes(payload)
    git(repo,"add","--",relative)
    diff=git(repo,"diff","--cached","--stat")
    git(repo,"commit","-m",message)
    revision=git(repo,"rev-parse","HEAD").strip()
    return {"previous":expected,"revision":revision,"path":relative,"sha256":hashlib.sha256(payload).hexdigest(),"diff_stat":diff.strip()}


def commit(repo,expected,service,environment,image,replicas):
    head(repo,expected)
    relative=file_for(service,environment)
    payload=(json.dumps(manifest(service,environment,image,replicas),sort_keys=True,indent=2)+"\n").encode()
    return save(repo,relative,payload,"FORGE reviewed declaration",expected)


def restore(repo,expected,revision,service,environment):
    head(repo,expected)
    if not HEX.fullmatch(revision):
        raise ValueError("Full prior revision required")
    git(repo,"merge-base","--is-ancestor",revision,expected)
    relative=file_for(service,environment)
    payload=git(repo,"show",revision+":"+relative).encode()
    data=json.loads(payload)
    # Recompute canonical supported declaration rather than restoring arbitrary content.
    wanted=manifest(service,environment,data["spec"]["template"]["spec"]["containers"][0]["image"],data["spec"]["replicas"])
    if wanted!=data:
        raise ValueError("Historical declaration violates current policy")
    return save(repo,relative,payload,"FORGE restore reviewed declaration",expected)


def main():
    p=argparse.ArgumentParser()
    p.add_argument("operation",choices=["init","commit","restore"])
    p.add_argument("repo",type=Path)
    p.add_argument("--expected")
    p.add_argument("--service")
    p.add_argument("--environment")
    p.add_argument("--image")
    p.add_argument("--replicas",type=int)
    p.add_argument("--revision")
    args=p.parse_args()
    if args.operation=="init":
        result={"revision":init(args.repo)}
    elif args.operation=="commit":
        result=commit(args.repo,args.expected,args.service,args.environment,args.image,args.replicas)
    else:
        result=restore(args.repo,args.expected,args.revision,args.service,args.environment)
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
