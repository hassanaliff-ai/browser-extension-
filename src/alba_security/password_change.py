"""Self-service password changes; credentials never enter audit records."""
from datetime import datetime
from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import String, Text, DateTime, or_, update
from sqlalchemy.orm import Mapped, mapped_column, Session
from argon2.exceptions import VerificationError, InvalidHashError

from alba_security.models import Base, utc_now
from alba_security.admin_auth import (AdminSession, AdminLoginChallenge,
    AuthenticationError, AuthenticationLocked, _utc)


class AccountPassword(Base):
    # Also supports the environment-provisioned head without changing its role
    # or authenticator encryption key. Only Argon2id hashes are persisted.
    __tablename__ = 'account_passwords'
    username: Mapped[str] = mapped_column(String(120), primary_key=True)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class PasswordChange(BaseModel):
    model_config = ConfigDict(extra='forbid', hide_input_in_errors=True)
    current_password: str = Field(min_length=1, max_length=512, repr=False)
    new_password: str = Field(min_length=12, max_length=128, repr=False)
    totp_code: str = Field(pattern=r'^[0-9]{6}$', repr=False)


class PasswordReset(BaseModel):
    model_config = ConfigDict(extra='forbid', hide_input_in_errors=True)
    username: str = Field(min_length=3, max_length=80, pattern=r'^[a-z0-9][a-z0-9._-]*$')
    new_password: str = Field(min_length=12, max_length=128, repr=False)
    totp_code: str = Field(pattern=r'^[0-9]{6}$', repr=False)


def install_password_change(app, session_scope, require_actor, directory, throttle):
    from alba_security.governance import audit
    from fastapi.exceptions import RequestValidationError
    from fastapi.exception_handlers import request_validation_exception_handler
    from fastapi.responses import JSONResponse

    @app.exception_handler(RequestValidationError)
    async def safe_validation(request, error):
        if request.url.path.endswith(('/api/admin/password', '/api/admin/password/reset')):
            errors = [{k: v for k, v in item.items() if k in {'type', 'loc', 'msg'}} for item in error.errors()]
            return JSONResponse(status_code=422, content={'detail': errors})
        return await request_validation_exception_handler(request, error)

    @app.post('/api/admin/password', dependencies=[Depends(throttle)])
    def change_password(payload: PasswordChange, actor: str = Depends(require_actor),
                        db: Session = Depends(session_scope)):
        account = directory.account(db, actor)
        now = _utc(account.clock())
        # Serialize with login/other changes through the persistent auth row.
        state = account._state(db)
        account = directory.account(db, actor)
        try:
            account._check_lockout(state, now)
            try:
                valid = account.hasher.verify(account.password_hash, payload.current_password)
            except (VerificationError, InvalidHashError):
                valid = False
            counter = account._matching_totp_counter(payload.totp_code, now, state.last_totp_counter)
            if not valid or counter is None:
                account._fail(db, state, now)
        except AuthenticationLocked:
            raise HTTPException(429, 'Too many verification attempts. Try again after the lockout.') from None
        except AuthenticationError:
            raise HTTPException(400, 'Current password or fresh authenticator code was not accepted.') from None
        if payload.new_password == payload.current_password:
            raise HTTPException(400, 'Choose a different new password.')
        return save_password(db, account, state, actor, payload.new_password, counter, now)

    def save_password(db, account, state, actor, new_password, counter, now):
        # Optimistic replay claim also protects SQLite without row locks.
        from alba_security.admin_auth import AdminAuthState
        claimed = db.execute(update(AdminAuthState).where(
            AdminAuthState.id == state.id, AdminAuthState.last_totp_counter < counter
        ).values(last_totp_counter=counter, failed_attempts=0, locked_until=None))
        if claimed.rowcount != 1:
            db.rollback()
            raise HTTPException(409, 'Verification changed. Use a fresh authenticator code.')
        row = db.get(AccountPassword, actor, populate_existing=True)
        if row is None:
            row = AccountPassword(username=actor)
            db.add(row)
        row.password_hash = account.hasher.hash(new_password)
        row.changed_at = now
        owns_session = AdminSession.username == actor
        owns_challenge = AdminLoginChallenge.username == actor
        if actor == directory.primary.username:
            owns_session = or_(owns_session, AdminSession.username.is_(None))
            owns_challenge = or_(owns_challenge, AdminLoginChallenge.username.is_(None))
        db.execute(update(AdminSession).where(owns_session, AdminSession.revoked_at.is_(None)).values(revoked_at=now))
        db.execute(update(AdminLoginChallenge).where(owns_challenge, AdminLoginChallenge.consumed_at.is_(None)).values(consumed_at=now))
        audit(db, 'authentication', 'authentication', actor, 'password_changed', sessions_revoked=True)
        db.commit()
        return {'changed': True, 'sign_in_required': True}


    @app.post('/api/admin/password/reset', dependencies=[Depends(throttle)])
    def reset_password(payload: PasswordReset, db: Session = Depends(session_scope)):
        account = directory.account(db, payload.username)
        rejected = 'Account or fresh authenticator code was not accepted. Keep your existing account.'
        if account is None:
            raise HTTPException(400, rejected)
        now = _utc(account.clock())
        state = account._state(db)
        account = directory.account(db, payload.username)
        try:
            account._check_lockout(state, now)
            counter = account._matching_totp_counter(payload.totp_code, now, state.last_totp_counter)
            if counter is None:
                account._fail(db, state, now)
        except AuthenticationLocked:
            raise HTTPException(429, 'Too many verification attempts. Try again after the lockout.') from None
        except AuthenticationError:
            raise HTTPException(400, rejected) from None
        return save_password(db, account, state, payload.username, payload.new_password, counter, now)
