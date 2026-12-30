"""Encrypted PostgreSQL backup and isolated restore verification.

Operator-only disposable drill. The script never accepts arbitrary hosts,
overwrites a database, exposes raw dumps, or uploads anything.
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg import sql

MAGIC = b"FORGE-DR-1"
MAX = 64 * 1024 * 1024
NAME = re.compile(r"forge_dr_[a-z0-9_]{1,40}$")


def database(value):
    if not NAME.fullmatch(value):
        raise ValueError("Only forge_dr_* disposable databases are allowed")
    return value


def seal(data, key):
    if len(key) != 32 or len(data) > MAX:
        raise ValueError("Invalid backup key or size")
    nonce = secrets.token_bytes(12)
    return MAGIC + nonce + AESGCM(key).encrypt(nonce, data, MAGIC)


def unseal(data, key):
    if len(key) != 32 or len(data) > MAX + 64 or not data.startswith(MAGIC):
        raise ValueError("Invalid backup format")
    offset = len(MAGIC)
    return AESGCM(key).decrypt(data[offset:offset+12], data[offset+12:], MAGIC)


def private_file(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def fingerprint(conn):
    tables = conn.execute(
        "SELECT schemaname,tablename FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema') ORDER BY 1,2"
    ).fetchall()
    result = {}
    for schema, table in tables:
        h = hashlib.sha256()
        count = 0
        # Named cursor prevents loading an entire table into memory. Data is never printed.
        with conn.cursor(name="forge_dr_" + secrets.token_hex(6)) as cursor:
            cursor.execute(sql.SQL("SELECT to_jsonb(t)::text FROM {}.{} AS t ORDER BY 1").format(sql.Identifier(schema),sql.Identifier(table)))
            for (row,) in cursor:
                h.update(row.encode()+b"\n")
                count += 1
        result[schema+"."+table]={"rows":count,"sha256":h.hexdigest()}
    return result


def execute(binary, args, env):
    subprocess.run([str(binary),*args],check=True,timeout=120,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def drill(source, target, path, port, user, bindir, key):
    source,target=database(source),database(target)
    if source==target or not 1024 <= port <= 65535 or not re.fullmatch(r"[a-zA-Z0-9_]{1,63}",user):
        raise ValueError("Invalid disposable recovery parameters")
    # Keep credentials in process environment, never argv or receipts.
    options={"host":"127.0.0.1","port":port,"user":user,"connect_timeout":5}
    env={"PATH":os.defpath,"LANG":"C.UTF-8","PGHOST":"127.0.0.1","PGPORT":str(port),"PGUSER":user,"PGCONNECT_TIMEOUT":"5"}
    for var in ("PGPASSWORD","PGPASSFILE","LD_LIBRARY_PATH"):
        if var in os.environ:
            env[var]=os.environ[var]
    created=False
    started=time.monotonic()
    try:
        with psycopg.connect(dbname="postgres",autocommit=True,**options) as admin:
            if admin.execute("SELECT 1 FROM pg_database WHERE datname=%s",(target,)).fetchone():
                raise ValueError("Restore target already exists")
            with tempfile.TemporaryDirectory(prefix="forge-dr-") as directory:
                dump=Path(directory)/"backup.dump"
                with psycopg.connect(dbname=source,**options) as conn:
                    conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    snapshot=conn.execute("SELECT pg_export_snapshot()").fetchone()[0]
                    before=fingerprint(conn)
                    execute(bindir/"pg_dump",["--format=custom","--no-owner","--no-privileges","--snapshot="+snapshot,"--file="+str(dump),"--dbname="+source],env)
                    if dump.stat().st_size > MAX:
                        raise ValueError("Backup exceeds disposable drill limit")
                    encrypted=seal(dump.read_bytes(),key)
                    private_file(path,encrypted)
                dump.unlink()
                recovered=unseal(path.read_bytes(),key)
                private_file(dump,recovered)
                restore_started=time.monotonic()
                admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(target)))
                created=True
                execute(bindir/"pg_restore",["--exit-on-error","--single-transaction","--no-owner","--no-privileges","--dbname="+target,str(dump)],env)
                with psycopg.connect(dbname=target,**options) as conn:
                    conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    after=fingerprint(conn)
                if before != after:
                    raise ValueError("Restored data does not match source snapshot")
                return {"backup_sha256":hashlib.sha256(encrypted).hexdigest(),"encrypted_bytes":len(encrypted),
                        "source":source,"isolated_target":target,"tables":len(before),
                        "rows":sum(v["rows"] for v in before.values()),"snapshot_verified":True,
                        "restore_seconds":round(time.monotonic()-restore_started,3),
                        "total_seconds":round(time.monotonic()-started,3),
                        "rpo_scope":"exported snapshot equality; not PITR or production RPO"}
    except BaseException:
        if created:
            with psycopg.connect(dbname="postgres",autocommit=True,**options) as admin:
                admin.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(target)))
        raise


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--source",required=True)
    parser.add_argument("--target",required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--port",type=int,required=True)
    parser.add_argument("--user",required=True)
    parser.add_argument("--bindir",type=Path,required=True)
    args=parser.parse_args()
    key=bytes.fromhex(os.environ["FORGE_DR_KEY"])
    print(json.dumps(drill(args.source,args.target,args.output,args.port,args.user,args.bindir.resolve(),key),indent=2))


if __name__=="__main__":
    main()
