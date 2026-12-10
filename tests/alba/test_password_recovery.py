"""Exercise real recovery requests against disposable accounts, never live users."""
from datetime import timedelta
import json
import pyotp
import pytest
from sqlalchemy import select
from alba_security.admin_auth import AdminLoginChallenge, AdminSession, _digest
from alba_security.admin_directory import AdminDirectory
from alba_security.password_change import AccountPassword
from alba_security.governance import GovernanceAudit
from alba_security.registration import RegisteredAdmin
from tests.alba.test_roles import roles, PASSWORD  # noqa: F401
from tests.alba.test_governance import system, SECRET  # noqa: F401

NEW = 'New private test-only password 2026!'

def fresh(app, username):
    directory = app.state.admin_directory
    moment = directory.primary.clock() + timedelta(seconds=60)
    directory.primary.clock = lambda: moment
    for account in directory.accounts.values():
        account.clock = lambda: moment
    with app.state.session_factory() as db:
        return directory.account(db, username).totp.at(moment)


@pytest.mark.parametrize('role', ['head_administrator', 'administrator', 'manager', 'normal_user'])
def test_recovery_preserves_account_role_data_and_revokes_sessions(roles, role):
    client, app, headers, _ = roles
    username = 'hasan' if role == 'head_administrator' else role
    old = 'primary-test-password' if role == 'head_administrator' else PASSWORD
    pending = client.post('/api/admin/login', json={'username': username, 'password': old}).json()
    code = fresh(app, username)
    result = client.post('/api/admin/password/reset', json={'username': username, 'totp_code': code, 'new_password': NEW})
    assert result.status_code == 200, result.text
    assert result.json() == {'changed': True, 'sign_in_required': True}
    assert client.get('/api/admin/me', headers=headers[role]).status_code == 401
    assert client.post('/api/admin/verify', json={'challenge_token': pending['challenge_token'], 'totp_code': code}).status_code == 401
    assert client.post('/api/admin/login', json={'username': username, 'password': old}).status_code == 401
    login = client.post('/api/admin/login', json={'username': username, 'password': NEW})
    assert login.status_code == 200
    # Reset codes cannot be replayed as either another reset or the login factor.
    replay = client.post('/api/admin/password/reset', json={'username': username, 'totp_code': code, 'new_password': NEW+'2'})
    assert replay.status_code == 400
    code = fresh(app, username)
    signed = client.post('/api/admin/verify', json={'challenge_token': login.json()['challenge_token'], 'totp_code': code})
    assert signed.status_code == 200
    own = {'Authorization': 'Bearer '+signed.json()['access_token']}
    assert client.get('/api/admin/me', headers=own).json()['role'] == role
    with app.state.session_factory() as db:
        credential = db.get(AccountPassword, username)
        assert credential.password_hash.startswith('$argon2id$')
        assert NEW not in credential.password_hash
        # Environment bootstrap passwords cannot regain access after a restart.
        restored = AdminDirectory(app.state.admin_directory.primary)
        assert restored.account(db, username).hasher.verify(restored.account(db, username).password_hash, NEW)
        audits = list(db.scalars(select(GovernanceAudit).where(GovernanceAudit.action=='password_changed')))
        assert len(audits) == 1
        assert NEW not in json.dumps([a.details for a in audits])
        assert code not in json.dumps([a.details for a in audits])


def test_wrong_unknown_disabled_and_rate_limited_recovery_cannot_change_password(system):
    client, app, headers, _ = system
    code = fresh(app, 'hasan')
    bad = next(f'{n:06}' for n in range(5) if f'{n:06}' != code)
    for name in ('not-a-user', 'hasan'):
        result = client.post('/api/admin/password/reset', json={'username': name, 'totp_code': bad, 'new_password': NEW})
        assert result.status_code == 400
        assert 'access_token' not in result.text
    with app.state.session_factory() as db:
        assert db.get(AccountPassword, 'hasan') is None
        row = db.get(RegisteredAdmin, 'reviewer'); row.status = 'disabled'; db.commit()
    assert client.post('/api/admin/password/reset', json={'username':'reviewer','totp_code':code,'new_password':NEW}).status_code == 400
    for _ in range(app.state.admin_directory.primary.max_failed_attempts):
        result = client.post('/api/admin/password/reset', json={'username':'hasan','totp_code':bad,'new_password':NEW})
    assert result.status_code == 429
    assert client.post('/api/admin/password/reset', json={'username':'hasan','totp_code':code,'new_password':NEW}).status_code == 429


def test_change_requires_current_password_and_cannot_choose_another_user(system):
    client, app, headers, _ = system
    code = fresh(app, 'hasan')
    body = {'current_password':'wrong', 'totp_code':code, 'new_password':NEW}
    assert client.post('/api/admin/password', json=body).status_code == 401
    assert client.post('/api/admin/password', headers=headers['hasan'], json=body).status_code == 400
    body['current_password'] = 'primary-test-password'
    assert client.post('/api/admin/password', headers=headers['hasan'], json={**body, 'username':'reviewer'}).status_code == 422
    assert client.post('/api/admin/password', headers=headers['hasan'], json=body).status_code == 200
    assert client.get('/api/admin/me',headers=headers['reviewer']).status_code == 200


def test_invalid_recovery_does_not_echo_private_credentials(system):
    client, _, _, _ = system
    secret = 'PRIVATE invalid code or password'
    result = client.post('/api/admin/password/reset', json={'username':'hasan', 'totp_code':secret,'new_password':secret,'unexpected':secret})
    assert result.status_code == 422
    assert secret not in result.text


def test_database_migrations_include_persistent_password_credentials():
    from alba_security.database_migration import load_metadata
    from alba_security.dbops.migrations import migration_files
    from pathlib import Path
    assert 'account_passwords' in load_metadata().tables
    revisions = migration_files(Path(__file__).resolve().parents[2] / 'sql' / 'migrations')
    password_revision = next(r for r in revisions if r['version'] == '0014')
    assert 'account_passwords' in password_revision['up']
