"""Small transaction adapter. SQLite is local-only; PostgreSQL is optional."""

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path


class DB:
    def __init__(self, url: str):
        self.url = url
        self.pg = url.startswith(("postgresql://", "postgres://"))
        if not self.pg and not url.startswith("sqlite:///"):
            raise ValueError("Unsupported database scheme")
        if not self.pg:
            self.path = Path(url.removeprefix("sqlite:///")).expanduser().resolve()
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
            os.close(fd)

    @contextmanager
    def transaction(self):
        if self.pg:
            import psycopg
            from psycopg.rows import dict_row

            conn = psycopg.connect(self.url, row_factory=dict_row, connect_timeout=5)
        else:
            conn = sqlite3.connect(self.path, timeout=10)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
        try:
            if self.pg:
                conn.execute("SET LOCAL lock_timeout = '10s'")
                # All governed writes serialize across FORGE processes.
                conn.execute("SELECT pg_advisory_xact_lock(887213337)")
            else:
                conn.execute("BEGIN IMMEDIATE")
            yield Tx(conn, self.pg)
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def migrate(self):
        import hashlib

        with self.transaction() as tx:
            tx.execute(
                "CREATE TABLE IF NOT EXISTS forge_schema_migrations (version TEXT PRIMARY KEY, checksum TEXT NOT NULL)"
            )
            directory = Path(__file__).parent / "data"
            migrations = sorted(directory.glob("[0-9][0-9][0-9].sql"))
            if self.pg:
                migrations += sorted(directory.glob("[0-9][0-9][0-9].pg.sql"))
            for migration in sorted(
                migrations, key=lambda p: (p.name[:3], p.name.endswith(".pg.sql"))
            ):
                data = migration.read_bytes()
                checksum = hashlib.sha256(data).hexdigest()
                old = tx.one(
                    "SELECT checksum FROM forge_schema_migrations WHERE version=?",
                    (migration.name,),
                )
                if old:
                    if old["checksum"] != checksum:
                        raise RuntimeError("Migration checksum changed")
                    continue
                for statement in data.decode().split(";"):
                    if statement.strip():
                        tx.execute(statement)
                tx.execute(
                    "INSERT INTO forge_schema_migrations VALUES (?,?)",
                    (migration.name, checksum),
                )


class Tx:
    def __init__(self, conn, pg):
        self.conn = conn
        self.pg = pg

    def set_scope(self, tenant, project):
        if self.pg:
            self.execute(
                "SELECT set_config('forge.tenant', ?, true), set_config('forge.project', ?, true)",
                (tenant, project),
            )
            self.auth_lookup("")
            self.worker_scan(False)

    def auth_lookup(self, digest):
        if self.pg:
            self.execute("SELECT set_config('forge.auth_digest', ?, true)", (digest,))

    def worker_scan(self, enabled):
        if self.pg:
            self.execute(
                "SELECT set_config('forge.worker_scan', ?, true)",
                ("on" if enabled else "off",),
            )

    def execute(self, sql, params=()):
        return self.conn.execute(sql.replace("?", "%s") if self.pg else sql, params)

    def one(self, sql, params=()):
        row = self.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def all(self, sql, params=()):
        return [dict(row) for row in self.execute(sql, params).fetchall()]
