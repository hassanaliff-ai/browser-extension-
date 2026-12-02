"""Cloud operator routing and TLS, without connecting to live accounts."""
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import database_ops as cli
from alba_security.dbops import common
from alba_security.dbops import backup

OWNER = 'postgresql://owner:fixture-password@ep-example-pooler.eu.aws.neon.tech/live?sslmode=require&channel_binding=require'
APP = OWNER.replace('owner:', 'runtime:')


def configured(tmp_path, monkeypatch, owner=OWNER, app=APP):
    private = tmp_path / '.private'
    private.mkdir()
    (private / 'cloud-database-operations.json').write_text(json.dumps(
        {'owner_url_dpapi': owner, 'runtime_url_dpapi': app}))
    monkeypatch.setattr(cli, 'secure_transform', lambda value, decrypt=False: value)
    monkeypatch.setattr(cli, 'stored_urls', lambda *args: pytest.fail('Cloud must not load local credentials'))
    monkeypatch.setattr(cli, 'admin_connection', lambda *args: pytest.fail('Cloud must not load the local administrator'))


def test_current_cloud_uses_direct_tls_connections_and_cloud_administrator(tmp_path, monkeypatch):
    configured(tmp_path, monkeypatch)
    owner, runtime, admin = cli.operation_connections(root=tmp_path)
    assert owner.host == runtime.host == 'ep-example.eu.aws.neon.tech'
    assert owner.database == runtime.database == admin['dbname'] == 'live'
    assert admin['user'] == 'owner'
    assert admin['sslmode'] == admin['channel_binding'] == 'require'


def test_current_cloud_rejects_different_runtime_database(tmp_path, monkeypatch):
    configured(tmp_path, monkeypatch, app=APP.replace('/live?', '/other?'))
    with pytest.raises(ValueError, match='same current database'):
        cli.operation_connections(root=tmp_path)


@pytest.mark.parametrize('url', [OWNER.replace('sslmode=require', 'sslmode=disable'),
    OWNER.replace('.neon.tech', '.example.com'), OWNER.replace('fixture-password', '')])
def test_cloud_requires_neon_credentials_and_tls(url):
    with pytest.raises(ValueError): cli.cloud_url(url)


def test_no_silent_local_fallback_when_active_database_is_cloud(tmp_path, monkeypatch):
    local = make_url('postgresql://local:fixture@localhost/history')
    monkeypatch.setattr(cli, 'stored_urls', lambda *args: (local, local))
    (tmp_path / '.env').write_text('DATABASE_URL=' + OWNER)
    with pytest.raises(ValueError, match='local fallback refused'):
        cli.operation_connections(root=tmp_path)


def test_pg_tools_keep_tls_and_password_out_of_command_line(monkeypatch, tmp_path):
    captured = {}
    def run(argv, **kwargs):
        captured.update(argv=argv, **kwargs)
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(common.subprocess, 'run', run)
    common.pg_tool('pg_dump', cli.cloud_url(OWNER), ['--file', str(tmp_path / 'backup.dump')])
    assert 'fixture-password' not in ' '.join(captured['argv'])
    assert captured['env']['PGPASSWORD'] == 'fixture-password'
    assert captured['env']['PGSSLMODE'] == captured['env']['PGCHANNELBINDING'] == 'require'
    assert captured['env']['PGCONNECT_TIMEOUT'] == '20'


def test_corrupt_backup_stops_before_any_restore_database_is_created(tmp_path, monkeypatch):
    folder = tmp_path / '.private/backups'
    folder.mkdir(parents=True)
    archive = folder / 'fixture.dump'
    archive.write_bytes(b'changed archive bytes')
    archive.with_suffix('.json').write_text(json.dumps({'format_version': 2, 'dump_sha256': 'wrong'}))
    monkeypatch.setattr(backup, 'disposable_database', lambda *args: pytest.fail('Must not connect for corrupt backup'))
    with pytest.raises(ValueError, match='checksum verification failed'):
        backup.verify_restore(tmp_path, archive, {}, make_url(OWNER))


def test_explicit_local_selection_remains_separate(tmp_path, monkeypatch):
    local = make_url('postgresql://local:fixture@localhost/history')
    monkeypatch.setattr(cli, 'stored_urls', lambda *args: (local, local))
    monkeypatch.setattr(cli, 'admin_connection', lambda *args: {'host': 'localhost'})
    owner, _, admin = cli.operation_connections('local', root=tmp_path)
    assert owner.host == admin['host'] == 'localhost'
