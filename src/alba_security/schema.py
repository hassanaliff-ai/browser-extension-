"""Create the current schema and preserve earlier scan and authentication rows."""

from __future__ import annotations

from sqlalchemy import Engine, inspect

from alba_security.models import Base


def ensure_schema(engine: Engine) -> None:
    """Create new tables and add columns introduced after prior releases.

    Existing installations of the prior prototype have all other columns but
    lack ``scans.override_id``. New installations get the full schema from
    metadata. Session and challenge identities are added for multiple
    administrators. The migration keeps existing scans and sessions intact.
    """
    Base.metadata.create_all(engine)
    inspector = inspect(engine)
    if 'file_reputation_cache' in inspector.get_table_names() and 'provider_evidence' not in {c['name'] for c in inspector.get_columns('file_reputation_cache')}:
        with engine.begin() as connection:
            conditional=' IF NOT EXISTS' if engine.dialect.name=='postgresql' else ''
            connection.exec_driver_sql('ALTER TABLE file_reputation_cache ADD COLUMN'+conditional+' provider_evidence JSON')
    if 'monthly_reports' in inspector.get_table_names():
        retired = {'sent_at', 'delivery_outcomes'} & {c['name'] for c in inspector.get_columns('monthly_reports')}
        if retired:
            if engine.dialect.name == 'postgresql':
                raise RuntimeError('Apply PostgreSQL migration 0012 before starting this release; email delivery has been removed.')
            if engine.dialect.name != 'sqlite':
                raise RuntimeError('Upgrade retired report-delivery columns before starting this release.')
            with engine.begin() as connection:
                connection.exec_driver_sql("UPDATE monthly_reports SET status='draft' WHERE status<>'draft'")
                for column in sorted(retired):
                    connection.exec_driver_sql('ALTER TABLE monthly_reports DROP COLUMN ' + column)
            inspector = inspect(engine)
    if 'device_registrations' in inspector.get_table_names() and 'last_heartbeat' not in {c['name'] for c in inspector.get_columns('device_registrations')}:
        with engine.begin() as connection:
            column_type='TIMESTAMP WITH TIME ZONE' if engine.dialect.name=='postgresql' else 'TIMESTAMP'
            connection.exec_driver_sql('ALTER TABLE device_registrations ADD COLUMN last_heartbeat '+column_type)
    if 'chrome_extension_observations' in inspector.get_table_names():
        columns={item['name'] for item in inspector.get_columns('chrome_extension_observations')}
        with engine.begin() as connection:
            for name in ('enabled','may_disable','may_enable'):
                if name not in columns:
                    connection.exec_driver_sql(f'ALTER TABLE chrome_extension_observations ADD COLUMN {name} BOOLEAN NOT NULL DEFAULT TRUE')
    for table in ('devices','extensions'):
        if table in inspector.get_table_names():
            columns={item['name'] for item in inspector.get_columns(table)}
            with engine.begin() as connection:
                for name,definition in {'inventory_removed':'BOOLEAN NOT NULL DEFAULT FALSE','inventory_revision':'INTEGER NOT NULL DEFAULT 1'}.items():
                    if name not in columns:connection.exec_driver_sql(f'ALTER TABLE {table} ADD COLUMN {name} {definition}')
    # Sessions and challenges issued before multiple administrators belonged to
    # the original primary account. Nullable names preserve that identity.
    for table in ("admin_login_challenges", "admin_sessions"):
        if table not in inspector.get_table_names():
            continue
        columns = {item["name"] for item in inspector.get_columns(table)}
        if "username" not in columns:
            with engine.begin() as connection:
                conditional = " IF NOT EXISTS" if engine.dialect.name == "postgresql" else ""
                connection.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN{conditional} username VARCHAR(120)")
    if 'registered_administrators' in inspector.get_table_names():
        columns = {item['name'] for item in inspector.get_columns('registered_administrators')}
        if 'account_expires_at' not in columns and engine.dialect.name == 'postgresql':
            raise RuntimeError('Apply PostgreSQL migration 0015 before starting this release; account validity requires an owner schema upgrade.')
        with engine.begin() as connection:
            for name, definition in {
                'role': "VARCHAR(30) NOT NULL DEFAULT 'normal_user'",
                'approved_by': 'VARCHAR(120)',
                'approved_at': 'TIMESTAMP',
                'account_expires_at': 'TIMESTAMP',
            }.items():
                if name not in columns:
                    connection.exec_driver_sql(f'ALTER TABLE registered_administrators ADD COLUMN {name} {definition}')
            if 'approved_by' not in columns:
                # Earlier releases allowed any administrator to approve. Require
                # fresh owner approval rather than inheriting an unverified grant.
                connection.exec_driver_sql("UPDATE registered_administrators SET status='pending_review' WHERE status='active'")
    if "scans" not in inspector.get_table_names():
        return
    columns = {item["name"] for item in inspector.get_columns("scans")}
    if "override_id" not in columns:
        with engine.begin() as connection:
            if engine.dialect.name == "postgresql":
                connection.exec_driver_sql(
                    "ALTER TABLE scans ADD COLUMN IF NOT EXISTS override_id "
                    "VARCHAR(36) REFERENCES admin_overrides(id)"
                )
            elif engine.dialect.name == "sqlite":
                connection.exec_driver_sql(
                    "ALTER TABLE scans ADD COLUMN override_id "
                    "VARCHAR(36) REFERENCES admin_overrides(id)"
                )
            else:
                raise RuntimeError("Existing database upgrade supports PostgreSQL or SQLite only")
    existing_indexes={item['name'] for item in inspect(engine).get_indexes('scans')}
    if 'ix_scans_override_id' not in existing_indexes:
        with engine.begin() as connection:
            connection.exec_driver_sql('CREATE INDEX ix_scans_override_id ON scans (override_id)')
    from alba_security.postgresql import extend_database_schema
    extend_database_schema(engine)
