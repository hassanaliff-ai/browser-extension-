"""Upgrade a populated legacy PostgreSQL account table and enforce its deadline."""
from datetime import timedelta
from argon2 import PasswordHasher
from sqlalchemy import text
from sqlalchemy.orm import Session
import pytest

from alba_security.admin_auth import AdminAuth
from alba_security.admin_directory import AdminDirectory
from alba_security.dbops.migrations import migration_files
from alba_security.models import utc_now
from alba_security.registration import RegisteredAdmin
from alba_security.schema import ensure_schema
from tests.alba.test_database_operations_postgresql import operator_database, MIGRATIONS  # noqa: F401
from tests.alba.test_governance import SECRET


def test_legacy_account_upgrade_preserves_unlimited_and_enforces_timed_access(operator_database, monkeypatch):
    engine, _, _ = operator_database
    with engine.begin() as db:
        db.exec_driver_sql('ALTER TABLE registered_administrators DROP COLUMN account_expires_at')
        db.exec_driver_sql("INSERT INTO registered_administrators (username,password_hash,totp_encrypted,status,role,approved_by,created_at) VALUES ('legacy-user','fixture','fixture','active','normal_user','fixture-head',CURRENT_TIMESTAMP)")
    with pytest.raises(RuntimeError, match='migration 0015'):
        ensure_schema(engine)
    revision = next(r for r in migration_files(MIGRATIONS) if r['version'] == '0015')
    with engine.begin() as db:
        db.exec_driver_sql(revision['up'])
        db.exec_driver_sql(revision['up'])
        assert db.scalar(text("SELECT account_expires_at IS NULL FROM registered_administrators WHERE username='legacy-user'"))
        assert db.scalar(text("SELECT data_type FROM information_schema.columns WHERE table_name='registered_administrators' AND column_name='account_expires_at'")) == 'timestamp with time zone'
    ensure_schema(engine)
    directory = AdminDirectory(AdminAuth('fixture-head', PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1).hash('isolated-password'), SECRET))
    expiry = utc_now() + timedelta(hours=1)
    with Session(engine) as db:
        assert directory.role(db, 'legacy-user') == 'normal_user'
        row = db.get(RegisteredAdmin, 'legacy-user')
        row.account_expires_at = expiry
        db.commit()
    with Session(engine) as db:
        assert db.get(RegisteredAdmin, 'legacy-user').account_expires_at == expiry
        assert directory.role(db, 'legacy-user') == 'normal_user'
        monkeypatch.setattr('alba_security.admin_directory.utc_now', lambda: expiry)
        assert directory.role(db, 'legacy-user') is None
