from datetime import timedelta
import pytest
from sqlalchemy import select
from alba_security.admin_auth import AdminAuth, AdminSession, _digest
from alba_security.governance import GovernanceAudit
from alba_security.models import utc_now
from alba_security.registration import RegisteredAdmin
from tests.alba.test_roles import roles, PASSWORD
from tests.alba.test_governance import system
from tests.alba.test_account_validity import pending, REASON
from tests.alba.test_threat_containment import submit, investigate

@pytest.mark.parametrize('role',['administrator','head_administrator'])
def test_admin_or_higher_can_change_expiry_with_audited_revocation(roles,role):
 client,app,h,_=roles
 expiry=(utc_now()+timedelta(days=2)).isoformat()
 response=client.post('/api/admin/accounts/normal_user/validity',headers=h[role],json={
  'account_expires_at':expiry,'confirmed':True,'reason':REASON})
 assert response.status_code==200,response.text
 assert response.json()['account_expires_at']==expiry
 assert client.get('/api/admin/me',headers=h['normal_user']).status_code==401
 with app.state.session_factory() as db:
  assert db.get(RegisteredAdmin,'normal_user').role=='normal_user'
  assert db.scalar(select(GovernanceAudit).where(GovernanceAudit.action=='account_validity_changed'))

def test_manager_cannot_set_expiry_during_approval_but_can_approve_without_it(roles):
 client,app,h,_=roles;pending(app)
 for value in [None,(utc_now()+timedelta(days=2)).isoformat()]:
  assert client.post('/api/admin/registrations/timed-user/approve',headers=h['manager'],json={
   'role':'normal_user','reason':REASON,'account_expires_at':value}).status_code==403
 assert client.post('/api/admin/registrations/timed-user/approve',headers=h['manager'],json={
  'role':'normal_user','reason':REASON}).status_code==200

@pytest.mark.parametrize('role',['manager','administrator','head_administrator'])
def test_operators_can_release_and_reactivate_but_not_erase_evidence(roles,role):
 client,app,h,_=roles;block=submit(client)['containment']
 path='/api/threat-blocks/'+block['id']
 body={'expected_revision':block['revision'],'confirmed':True,'reason':'Completed review supports this controlled block change'}
 released=client.post(path+'/release',headers=h[role],json=body)
 assert released.status_code==200,released.text
 assert not released.json()['active']
 assert client.get('/api/cases/'+block['case_id'],headers=h[role]).json()['status']=='open'
 with app.state.session_factory() as db:
  event=db.scalar(select(GovernanceAudit).where(GovernanceAudit.reference==block['id'],GovernanceAudit.action=='released'))
  assert event.actor==role if role!='head_administrator' else event.actor=='hasan'
  assert event.details['reason']==body['reason'] and event.details['direct_release'] is True
 body['expected_revision']=released.json()['revision']
 blocked=client.post(path+'/reactivate',headers=h[role],json=body)
 assert blocked.status_code==200,blocked.text
 assert blocked.json()['active'] and blocked.json()['scan_id']==block['scan_id']
 assert client.post(path+'/reactivate',headers=h[role],json=body).status_code==409

def test_normal_user_cannot_change_any_block(roles):
 client,_,h,_=roles;block=submit(client)['containment']
 for action in ['release','reactivate']:
  assert client.post('/api/threat-blocks/'+block['id']+'/'+action,headers=h['normal_user'],json={
   'expected_revision':block['revision'],'confirmed':True,'reason':REASON}).status_code==403

@pytest.mark.parametrize('changes',[{'reason':''},{'reason':'short'},{'confirmed':False},{'confirmed':'true'},{'confirmed':1}])
def test_direct_release_rejects_missing_reason_or_non_boolean_confirmation(system,changes):
 client,_,h,_=system;block=submit(client)['containment']
 body={'expected_revision':block['revision'],'confirmed':True,'reason':REASON,**changes}
 response=client.post('/api/threat-blocks/'+block['id']+'/release',headers=h['hasan'],json=body)
 assert response.status_code==422,response.text
 assert client.get('/api/threat-blocks',headers=h['hasan']).json()[0]['active']

def test_no_timeout_session_still_supports_sign_out(roles):
 client,app,h,_=roles
 with app.state.session_factory() as db:
  db.get(AdminSession,_digest(h['normal_user']['Authorization'][7:])).expires_at=utc_now()-timedelta(days=60)
  db.commit()
 assert client.get('/api/admin/me',headers=h['normal_user']).status_code==200
 assert client.post('/api/admin/logout',headers=h['normal_user']).status_code==200
 assert client.get('/api/admin/me',headers=h['normal_user']).status_code==401
