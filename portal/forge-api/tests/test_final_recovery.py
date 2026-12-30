import os
import runpy
from pathlib import Path

import pytest

# Cryptography belongs to the trusted execution environment, not public routes.
from cryptography.exceptions import InvalidTag

module = runpy.run_path(
    str(Path(__file__).resolve().parents[3] / "scripts/recovery_drill.py")
)


@pytest.mark.parametrize(
    "name",
    [
        "postgres",
        "forge_test",
        "forge_dr_",
        "forge_dr_a;drop",
        "../../forge_dr_a",
        "forge_dr_A",
        "forge_dr_" + "a" * 41,
    ],
)
def test_recovery_rejects_non_disposable_names(name):
    with pytest.raises(ValueError):
        module["database"](name)


@pytest.mark.parametrize("data", [b"", b"database\0snapshot", b"x" * 65536])
def test_encrypted_recovery_roundtrip(data):
    key = os.urandom(32)
    sealed = module["seal"](data, key)
    assert module["unseal"](sealed, key) == data
    assert module["seal"](data, key) != sealed
    with pytest.raises(InvalidTag):
        module["unseal"](sealed, os.urandom(32))
    with pytest.raises(InvalidTag):
        module["unseal"](sealed[:-1] + bytes([sealed[-1] ^ 1]), key)


def test_backup_file_no_overwrite_or_symlink(tmp_path):
    file = tmp_path / "backup"
    module["private_file"](file, b"encrypted")
    assert file.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        module["private_file"](file, b"replacement")
    link = tmp_path / "link"
    link.symlink_to(file)
    with pytest.raises(FileExistsError):
        module["private_file"](link, b"replacement")
    assert file.read_bytes() == b"encrypted"


@pytest.mark.skipif(
    os.getenv("FORGE_RUN_DR_TESTS") != "1",
    reason="Explicit disposable PostgreSQL recovery drill required",
)
def test_actual_pg_dump_encrypted_restore(tmp_path):
    import uuid

    import psycopg
    from psycopg import sql

    tail = uuid.uuid4().hex[:12]
    source = "forge_dr_src_" + tail
    target = "forge_dr_dst_" + tail
    port = int(os.environ["FORGE_DR_PORT"])
    user = os.environ["FORGE_DR_USER"]
    options = {"host": "127.0.0.1", "port": port, "user": user}
    with psycopg.connect(dbname="postgres", autocommit=True, **options) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(source)))
        try:
            with psycopg.connect(dbname=source, **options) as conn:
                conn.execute("CREATE TABLE sample(id int primary key, payload text)")
                conn.execute(
                    "INSERT INTO sample SELECT i,md5(i::text) FROM generate_series(1,100) i"
                )
            backup = tmp_path / "backup.enc"
            result = module["drill"](
                source,
                target,
                backup,
                port,
                user,
                Path(os.environ["FORGE_DR_BINDIR"]),
                os.urandom(32),
            )
            assert result["snapshot_verified"] and result["rows"] == 100
            assert result["restore_seconds"] >= 0
            assert backup.read_bytes().startswith(module["MAGIC"])
            with psycopg.connect(dbname=target, **options) as restored:
                assert (
                    restored.execute("SELECT count(*) FROM sample").fetchone()[0] == 100
                )
        finally:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(target))
            )
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(source))
            )
