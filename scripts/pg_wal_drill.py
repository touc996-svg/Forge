"""Opt-in PostgreSQL PITR and fenced local failover on newly created clusters.

Only private Unix sockets, no TCP listeners, no user database/host arguments.
Requires a non-root user and installed matching PostgreSQL binaries.
"""
import argparse
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

import psycopg


def wait_until(predicate, seconds=30):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if predicate():
            return
        time.sleep(.2)
    raise RuntimeError("Disposable recovery condition timed out")


def drill(bindir, mode):
    if os.getenv("FORGE_WAL_LOOPBACK_DISPOSABLE") == "1":
        import runpy
        receipt = runpy.run_path(str(Path(__file__).with_name("postgres_physical_drill.py")))["drill"](bindir)
        return {**receipt,"mode":mode,"later_row_excluded":receipt["pitr_later_write_excluded"],"promoted_write_verified":receipt["post_promotion_write_verified"]}
    if mode not in {"pitr","failover"} or os.geteuid()==0:
        raise ValueError("Non-root disposable PITR or failover mode required")
    bindir=Path(bindir).resolve()
    for name in ("initdb","pg_ctl","pg_basebackup"):
        if not (bindir/name).is_file():
            raise ValueError("Matching PostgreSQL tools required")
    env={"PATH":os.defpath+":"+str(bindir),"LANG":"C","LC_ALL":"C","PGCONNECT_TIMEOUT":"3"}
    with tempfile.TemporaryDirectory(prefix="forge-wal-",dir="/tmp") as temp:
        root=Path(temp)
        socket=root/"sock"
        socket.mkdir(mode=0o700)
        archive=root/"archive"
        archive.mkdir(mode=0o700)
        primary=root/"primary"
        copy=root/"copy"
        ports={primary:55461,copy:55462}
        started=[]
        def cmd(name,*args,check=True):
            return subprocess.run([str(bindir/name),*map(str,args)],env=env,check=check,timeout=90,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL)
        def config(folder,lines):
            with (folder/"postgresql.conf").open("a") as f:
                f.write("\n"+lines+"\n")
        def start(folder):
            started.append(folder)
            cmd("pg_ctl","-D",folder,"-l",root/(folder.name+".log"),"-w","-t","45","start")
        def stop(folder):
            cmd("pg_ctl","-D",folder,"-m","fast","-w","-t","30","stop")
            if cmd("pg_ctl","-D",folder,"status",check=False).returncode!=3:
                raise RuntimeError("Old primary not verifiably stopped")
        def connect(folder):
            return psycopg.connect(host=str(socket),port=ports[folder],user="forge_dr",dbname="postgres",autocommit=True,connect_timeout=3)
        begin=time.monotonic()
        try:
            cmd("initdb","-D",primary,"-U","forge_dr","--auth-local=trust","--auth-host=reject","--no-locale")
            config(primary,f"listen_addresses = ''\nunix_socket_directories = '{socket}'\nport = {ports[primary]}\nwal_level = replica\nmax_wal_senders = 5\narchive_mode = on\narchive_command = 'test ! -f {archive}/%f && cp %p {archive}/%f'\n")
            start(primary)
            with connect(primary) as c:
                c.execute("CREATE TABLE sample(id integer PRIMARY KEY)")
                c.execute("INSERT INTO sample VALUES (1)")
            args=["--host",str(socket),"--port",str(ports[primary]),"--username","forge_dr","--pgdata",str(copy),"--wal-method=stream","--checkpoint=fast","--no-password"]
            if mode=="failover":
                args.append("--write-recovery-conf")
            cmd("pg_basebackup",*args)
            config(copy,f"port = {ports[copy]}\narchive_mode = off\n")
            if mode=="pitr":
                with connect(primary) as c:
                    c.execute("INSERT INTO sample VALUES (2)")
                    c.execute("SELECT pg_create_restore_point('forge_recovery_target')")
                    c.execute("INSERT INTO sample VALUES (3)")
                    segment=c.execute("SELECT pg_walfile_name(pg_current_wal_insert_lsn())").fetchone()[0]
                    c.execute("SELECT pg_switch_wal()")
                wait_until(lambda:(archive/segment).is_file())
                stop(primary)
                (copy/"recovery.signal").touch(mode=0o600)
                config(copy,f"restore_command = 'cp {archive}/%f %p'\nrecovery_target_name = 'forge_recovery_target'\nrecovery_target_action = 'promote'\n")
                start(copy)
                def recovered():
                    with connect(copy) as c:
                        return not c.execute("SELECT pg_is_in_recovery()").fetchone()[0]
                wait_until(recovered)
                with connect(copy) as c:
                    rows=c.execute("SELECT id FROM sample ORDER BY id").fetchall()
                    if rows != [(1,),(2,)]:
                        raise RuntimeError("PITR target mismatch")
                return {"mode":"pitr","target_rows":[1,2],"later_row_excluded":True,"seconds":round(time.monotonic()-begin,3),"scope":"new disposable local cluster only"}
            start(copy)
            with connect(primary) as c:
                c.execute("INSERT INTO sample VALUES (2)")
            def replicated():
                with connect(copy) as c:
                    return c.execute("SELECT pg_is_in_recovery()").fetchone()[0] and c.execute("SELECT count(*) FROM sample").fetchone()[0]==2
            wait_until(replicated)
            stop(primary)
            cmd("pg_ctl","-D",copy,"-w","-t","30","promote")
            with connect(copy) as c:
                if c.execute("SELECT pg_is_in_recovery()").fetchone()[0]:
                    raise RuntimeError("Standby not promoted")
                c.execute("INSERT INTO sample VALUES (3)")
                if c.execute("SELECT id FROM sample ORDER BY id").fetchall()!=[(1,),(2,),(3,)]:
                    raise RuntimeError("Replication consistency mismatch")
            return {"mode":"failover","old_primary_stopped":True,"promoted_write_verified":True,"rows":3,"seconds":round(time.monotonic()-begin,3),"scope":"local process fencing only; no distributed fencing guarantee"}
        finally:
            for folder in reversed(started):
                if cmd("pg_ctl","-D",folder,"status",check=False).returncode==0:
                    cmd("pg_ctl","-D",folder,"-m","immediate","-w","-t","30","stop")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--bindir",required=True,type=Path)
    parser.add_argument("--mode",required=True,choices=["pitr","failover"])
    args=parser.parse_args()
    print(json.dumps(drill(args.bindir,args.mode),indent=2))
