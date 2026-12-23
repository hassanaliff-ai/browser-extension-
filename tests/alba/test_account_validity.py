"""Account deadlines are durable grants, independent of session lifetime."""
from datetime import timedelta, timezone
import secrets
import pyotp
import pytest
from argon2 import PasswordHasher
from sqlalchemy import select
from alba_security.admin_auth import AdminSession, _digest, _utc
from alba_security.governance import GovernanceAudit
from alba_security.models import utc_now
from alba_security.registration import RegisteredAdmin
from tests.alba.test_roles import roles, PASSWORD  # noqa: F401
from tests.alba.test_governance import system  # noqa: F401

REASON='Identity and required access period were verified by the reviewer'


def pending(app,name='timed-user',role='normal_user'):
    with app.state.session_factory() as db:
        db.add(RegisteredAdmin(username=name,password_hash=PasswordHasher(time_cost=1,memory_cost=1024,parallelism=1).hash(PASSWORD),
            totp_encrypted=app.state.admin_directory.cipher().encrypt(pyotp.random_base32().encode()).decode(),
            status='pending_review',role=role))
        db.commit()


def session(app,name):
    token=secrets.token_urlsafe(32)
    with app.state.session_factory() as db:
        db.add(AdminSession(username=name,token_hash=_digest(token),expires_at=utc_now()+timedelta(days=1)))
        db.commit()
    return {'Authorization':'Bearer '+token}


@pytest.mark.parametrize('reviewer,role',[('administrator','normal_user'),('administrator','manager'),('head_administrator','administrator')])
def test_authorized_reviewer_sets_future_expiry_and_it_is_audited(roles,reviewer,role):
    client,app,h,_=roles;pending(app,role=role)
    expiry=(utc_now()+timedelta(days=3)).astimezone(timezone(timedelta(hours=3)))
    result=client.post('/api/admin/registrations/timed-user/approve',headers=h[reviewer],
        json={'reason':REASON,'role':role,'account_expires_at':expiry.isoformat()})
    assert result.status_code==200,result.text
    assert result.json()['account_expires_at']==expiry.astimezone(timezone.utc).isoformat()
    with app.state.session_factory() as db:
        row=db.get(RegisteredAdmin,'timed-user')
        assert _utc(row.account_expires_at)==expiry and row.approved_by==('hasan' if reviewer=='head_administrator' else reviewer)
        event=db.scalar(select(GovernanceAudit).where(GovernanceAudit.action=='registration_approved',GovernanceAudit.reference=='timed-user'))
        assert event.details['account_expires_at']==expiry.astimezone(timezone.utc).isoformat()


@pytest.mark.parametrize('explicit',[False,True])
def test_omitted_or_explicit_null_expiry_preserves_unlimited_accounts(roles,explicit):
    client,app,h,_=roles;pending(app)
    body={'reason':REASON,'role':'normal_user'}
    if explicit:body['account_expires_at']=None
    assert client.post('/api/admin/registrations/timed-user/approve',headers=h['administrator'],json=body).status_code==200
    auth=session(app,'timed-user');profile=client.get('/api/admin/me',headers=auth).json()
    assert profile['account_expires_at'] is None and profile['account_expired'] is False


@pytest.mark.parametrize('invalid',['2000-01-01T00:00:00Z','2099-01-01T00:00:00','not-a-date','',True])
def test_invalid_or_past_expiry_does_not_approve_an_account(roles,invalid):
    client,app,h,_=roles;pending(app)
    result=client.post('/api/admin/registrations/timed-user/approve',headers=h['administrator'],
        json={'reason':REASON,'role':'normal_user','account_expires_at':invalid})
    assert result.status_code==422,result.text
    with app.state.session_factory() as db:assert db.get(RegisteredAdmin,'timed-user').status=='pending_review'


def test_account_expiry_denies_existing_sessions_and_fresh_login_at_the_boundary(roles,monkeypatch):
    client,app,h,_=roles;pending(app);expiry=utc_now()+timedelta(minutes=5)
    assert client.post('/api/admin/registrations/timed-user/approve',headers=h['administrator'],json={
        'reason':REASON,'role':'normal_user','account_expires_at':expiry.isoformat()}).status_code==200
    auth=session(app,'timed-user')
    assert client.get('/api/admin/me',headers=auth).status_code==200
    monkeypatch.setattr('alba_security.admin_directory.utc_now',lambda:expiry)
    for path in ['/api/admin/me','/api/my/scans','/api/risk-policy']:
        assert client.get(path,headers=auth).status_code==401
    assert client.post('/api/admin/login',json={'username':'timed-user','password':PASSWORD}).status_code==401
    rows=client.get('/api/admin/accounts',headers=h['head_administrator']).json()
    row=next(x for x in rows if x['username']=='timed-user')
    assert row['account_expired'] is True and row['access_active'] is False


def test_expired_reviewer_invalidates_their_approval_chain(roles,monkeypatch):
    client,app,h,_=roles;expiry=utc_now()+timedelta(minutes=5)
    with app.state.session_factory() as db:
        db.get(RegisteredAdmin,'manager').account_expires_at=expiry
        db.get(RegisteredAdmin,'normal_user').approved_by='manager';db.commit()
    assert client.get('/api/admin/me',headers=h['normal_user']).status_code==200
    monkeypatch.setattr('alba_security.admin_directory.utc_now',lambda:expiry)
    assert client.get('/api/admin/me',headers=h['normal_user']).status_code==401
    assert client.get('/api/admin/me',headers=h['manager']).status_code==401


def test_old_session_deadline_no_longer_ends_an_active_account_session(roles):
    client,app,h,_=roles
    with app.state.session_factory() as db:
        db.get(RegisteredAdmin,'normal_user').account_expires_at=utc_now()+timedelta(days=7)
        token=h['normal_user']['Authorization'][7:]
        db.get(AdminSession,_digest(token)).expires_at=utc_now()-timedelta(seconds=1);db.commit()
    assert client.get('/api/admin/me',headers=h['normal_user']).status_code==200
    assert client.post('/api/admin/login',json={'username':'normal_user','password':PASSWORD}).status_code==200


@pytest.mark.parametrize('reviewer',['manager','normal_user'])
def test_manager_and_normal_user_cannot_change_existing_account_validity(roles,reviewer):
    client,app,h,_=roles
    response=client.post('/api/admin/accounts/normal_user/validity',headers=h[reviewer],
        json={'account_expires_at':None,'confirmed':True,'reason':REASON})
    assert response.status_code==403


def test_head_can_renew_expired_account_but_old_sessions_stay_revoked(roles):
    client,app,h,_=roles
    with app.state.session_factory() as db:
        db.get(RegisteredAdmin,'normal_user').account_expires_at=utc_now()-timedelta(seconds=1);db.commit()
    assert client.get('/api/admin/me',headers=h['normal_user']).status_code==401
    response=client.post('/api/admin/accounts/normal_user/validity',headers=h['head_administrator'],
        json={'account_expires_at':None,'confirmed':True,'reason':REASON})
    assert response.status_code==200,response.text
    assert response.json()['sessions_revoked'] and response.json()['account_expires_at'] is None
    assert client.get('/api/admin/me',headers=h['normal_user']).status_code==401
    assert client.get('/api/admin/me',headers=session(app,'normal_user')).status_code==200
    with app.state.session_factory() as db:
        row=db.get(RegisteredAdmin,'normal_user')
        assert row.role=='normal_user' and row.approved_by=='hasan'
        assert db.scalar(select(GovernanceAudit).where(GovernanceAudit.action=='account_validity_changed')).actor=='hasan'


def test_head_account_and_explicit_confirmation_are_protected(roles):
    client,app,h,_=roles;head=h['head_administrator']
    valid={'account_expires_at':None,'confirmed':True,'reason':REASON}
    assert client.post('/api/admin/accounts/hasan/validity',headers=head,json=valid).status_code==409
    for change in [{'confirmed':False},{'role':'administrator'},{'account_expires_at':'2000-01-01T00:00:00Z'}]:
        assert client.post('/api/admin/accounts/normal_user/validity',headers=head,json={**valid,**change}).status_code==422
    assert client.post('/api/admin/accounts/normal_user/validity',headers=head,json={'confirmed':True,'reason':REASON}).status_code==422


def test_expiry_does_not_bypass_approval_role_permissions(roles):
    client,app,h,_=roles;pending(app,role='manager')
    assert client.post('/api/admin/registrations/timed-user/approve',headers=h['manager'],
        json={'role':'manager','reason':REASON,'account_expires_at':(utc_now()+timedelta(days=1)).isoformat()}).status_code==403


def test_account_expiring_between_password_and_authenticator_cannot_finish_signin(roles, monkeypatch):
    client, app, _, _ = roles
    first = client.post('/api/admin/login', json={'username':'normal_user','password':PASSWORD})
    assert first.status_code == 200
    with app.state.session_factory() as db:
        row = db.get(RegisteredAdmin, 'normal_user')
        secret = app.state.admin_directory.cipher().decrypt(row.totp_encrypted.encode()).decode()
        expiry = utc_now() + timedelta(minutes=1)
        row.account_expires_at = expiry
        db.commit()
    monkeypatch.setattr('alba_security.admin_directory.utc_now', lambda: expiry)
    result = client.post('/api/admin/verify', json={'challenge_token':first.json()['challenge_token'],'totp_code':pyotp.TOTP(secret).now()})
    assert result.status_code == 401
