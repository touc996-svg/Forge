"""Disposable PostgreSQL physical backup, named PITR, streaming and fenced promotion.

Creates only new private temporary clusters, uses loopback and never connects
to an existing database. No production failover or network fencing claim.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

import psycopg


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def until(fn, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = fn()
            if value:
                return value
        except psycopg.OperationalError:
            pass
        time.sleep(0.15)
    raise RuntimeError("PostgreSQL recovery condition was not observed before timeout")


def drill(bindir):
    bindir = Path(bindir).resolve()
    with tempfile.TemporaryDirectory(prefix="forge-physical-dr-") as directory:
        root = Path(directory)
        primary, standby, pitr, archive = [root / x for x in ("primary", "standby", "pitr", "archive")]
        archive.mkdir(mode=0o700)
        env = {"PATH": os.defpath, "LANG": "C.UTF-8", "HOME": str(root)}
        processes = []
        def cmd(tool, *args, timeout=90):
            return subprocess.run([str(bindir/tool), *map(str,args)], env=env, check=True,
                                  capture_output=True, text=True, timeout=timeout).stdout
        def start(path, port):
            log = (root/(path.name+".log")).open("wb")
            proc = subprocess.Popen([str(bindir/"postgres"), "-D", str(path), "-h", "127.0.0.1",
                                     "-p", str(port), "-c", "unix_socket_directories="],
                                    env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL)
            log.close()
            processes.append(proc)
            return proc
        def connect(port):
            return psycopg.connect(host="127.0.0.1", port=port, dbname="postgres", user="forge_dr",
                                  connect_timeout=2, autocommit=True)
        def query(port, statement, args=()):
            with connect(port) as conn:
                return conn.execute(statement,args).fetchone()
        def rows(port):
            with connect(port) as conn:
                return conn.execute("SELECT id,payload FROM recovery_check ORDER BY id").fetchall()
        def digest(data):
            return hashlib.sha256(json.dumps(data,separators=(",",":")).encode()).hexdigest()
        def stop(proc):
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=30)
            if proc.returncode != 0:
                raise RuntimeError("Disposable PostgreSQL did not shut down cleanly")
        try:
            cmd("initdb","-D",primary,"-U","forge_dr","--encoding=UTF8","--locale=C","--auth=trust")
            with (primary/"postgresql.conf").open("a") as f:
                f.write("\nwal_level=replica\nmax_wal_senders=4\narchive_mode=on\n"
                        + "archive_command = 'test -f "+str(archive)+"/%f || cp %p "+str(archive)+"/%f'\n")
            port = free_port()
            original = start(primary,port)
            until(lambda:query(port,"SELECT 1"))
            with connect(port) as conn:
                conn.execute("CREATE TABLE recovery_check(id int PRIMARY KEY,payload text NOT NULL)")
                conn.execute("INSERT INTO recovery_check SELECT i, 'before-'||i FROM generate_series(1,100) AS i")
            initial = rows(port)
            started = time.monotonic()
            cmd("pg_basebackup","-h","127.0.0.1","-p",port,"-U","forge_dr","-D",standby,"-X","stream","--checkpoint=fast")
            cmd("pg_verifybackup",standby)
            shutil.copytree(standby,pitr)
            # The physical copy has no recovery credentials or production connection.
            (standby/"standby.signal").touch()
            with (standby/"postgresql.auto.conf").open("a") as f:
                f.write(f"\nprimary_conninfo = 'host=127.0.0.1 port={port} user=forge_dr'\narchive_mode=off\n")
            replica_port = free_port()
            replica = start(standby,replica_port)
            until(lambda:query(replica_port,"SELECT pg_is_in_recovery()")[0])
            with connect(port) as conn:
                conn.execute("INSERT INTO recovery_check VALUES(101,'restore-point')")
                target_lsn = conn.execute("SELECT pg_create_restore_point('forge_closeout_target')").fetchone()[0]
            target_rows = rows(port)
            with connect(port) as conn:
                conn.execute("INSERT INTO recovery_check VALUES(102,'after-target')")
                write_lsn = conn.execute("SELECT pg_current_wal_lsn()").fetchone()[0]
                conn.execute("SELECT pg_switch_wal()")
            until(lambda: query(replica_port,"SELECT pg_last_wal_replay_lsn() >= %s::pg_lsn",(write_lsn,))[0])
            current = rows(port)
            assert rows(replica_port)==current
            streaming = query(port,"SELECT state,sync_state FROM pg_stat_replication WHERE state='streaming'")
            assert streaming
            wal_file = query(port,"SELECT pg_walfile_name(%s::pg_lsn)",(target_lsn,))[0]
            until(lambda: (archive/wal_file).is_file())
            (pitr/"recovery.signal").touch()
            with (pitr/"postgresql.auto.conf").open("a") as f:
                f.write("\narchive_mode=off\n"
                        + "restore_command = 'cp "+str(archive)+"/%f %p'\n"
                        + "recovery_target_name = 'forge_closeout_target'\nrecovery_target_action=promote\n")
            recovery_port = free_port()
            pitr_started = time.monotonic()
            recovered = start(pitr,recovery_port)
            until(lambda: not query(recovery_port,"SELECT pg_is_in_recovery()")[0])
            assert rows(recovery_port)==target_rows
            pitr_seconds = time.monotonic()-pitr_started
            # Fence the old writer by shutting down our owned process before
            # promotion. Verify connection failure, not just a command exit.
            promotion_started = time.monotonic()
            stop(original)
            try:
                connect(port).close()
            except psycopg.OperationalError:
                pass
            else:
                raise RuntimeError("Old primary still reachable; refuse promotion")
            assert query(replica_port,"SELECT pg_promote(true,30)")[0]
            assert not query(replica_port,"SELECT pg_is_in_recovery()")[0]
            assert rows(replica_port)==current
            with connect(replica_port) as conn:
                conn.execute("INSERT INTO recovery_check VALUES(103,'promoted-writer')")
            assert len(rows(replica_port))==103
            return {"postgres_version":query(replica_port,"SHOW server_version")[0],
                    "basebackup_verified":True,"streaming_state":streaming[0],
                    "replication_sync_state":streaming[1],"replay_lsn_verified":True,
                    "old_primary_stopped_and_unreachable":True,"promotion_verified":True,
                    "post_promotion_write_verified":True,"initial_rows":len(initial),
                    "pitr_rows":len(target_rows),"pitr_digest":digest(target_rows),
                    "pitr_later_write_excluded":True,"replicated_rows":len(current),
                    "replicated_digest":digest(current),"pitr_seconds":round(pitr_seconds,3),
                    "failover_seconds":round(time.monotonic()-promotion_started,3),
                    "total_seconds":round(time.monotonic()-started,3),
                    "scope":"Disposable single-host stop fencing, asynchronous streaming replay verified before promotion; not distributed production fencing."}
        finally:
            for proc in reversed(processes):
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bindir",required=True,type=Path)
    args=p.parse_args()
    print(json.dumps(drill(args.bindir),indent=2))
