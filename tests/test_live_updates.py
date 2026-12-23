"""Offline WebSocket security and update behaviour using two dummy users."""
import json
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from sqlalchemy import delete
from tests.test_scan_access_control import access_lab, USERS
from alba_security.admin_auth import AdminSession
from alba_security.models import Scan

ORIGIN = 'chrome-extension://' + 'a' * 32


def ticket(client, headers):
    response = client.post('/api/live-ticket', headers=headers, json={'origin': ORIGIN})
    assert response.status_code == 200, response.text
    return response.json()['ticket']


def connect(client):
    return client.websocket_connect('/api/live', headers={'origin': ORIGIN})


def test_ticket_requires_existing_authenticated_session(access_lab):
    app, _, _ = access_lab
    with TestClient(app) as c:
        assert c.post('/api/live-ticket', json={'origin': ORIGIN}).status_code == 401


def test_ticket_rejects_web_origin_and_caller_actor(access_lab):
    app, headers, _ = access_lab
    with TestClient(app) as c:
        assert c.post('/api/live-ticket',headers=headers[USERS[0]],json={'origin':'https://evil.example'}).status_code==422
        assert c.post('/api/live-ticket',headers=headers[USERS[0]],json={'origin':ORIGIN,'actor':USERS[1]}).status_code==422


def test_web_origin_and_url_credentials_are_denied(access_lab):
    app, _, _ = access_lab
    with TestClient(app) as c:
        for url, origin in [('/api/live','https://evil.example'),('/api/live?ticket=secret',ORIGIN)]:
            with pytest.raises(WebSocketDisconnect):
                with c.websocket_connect(url,headers={'origin':origin}):pass


def test_ticket_is_one_use_and_not_exposed_in_notices(access_lab):
    app, headers, _ = access_lab
    with TestClient(app) as c:
        value=ticket(c,headers[USERS[0]])
        with connect(c) as ws:
            ws.send_json({'ticket':value})
            assert ws.receive_json()=={'type':'ready','protocol':1}
        with connect(c) as ws:
            ws.send_json({'ticket':value})
            with pytest.raises(WebSocketDisconnect):ws.receive_json()


def test_foreign_changes_are_not_announced_and_own_changes_are(access_lab):
    app, headers, ids=access_lab;app.state.live_check_seconds=.03
    with TestClient(app) as c,connect(c) as ws:
        ws.send_json({'ticket':ticket(c,headers[USERS[0]])});assert ws.receive_json()['type']=='ready'
        with app.state.session_factory() as db:
            db.get(Scan,ids[USERS[1]]).score=45;db.commit()
        assert ws.receive_json()=={'type':'heartbeat'}
        with app.state.session_factory() as db:
            db.get(Scan,ids[USERS[0]]).score=45;db.commit()
        notice=ws.receive_json()
        assert notice=={'type':'changed'}
        assert USERS[1] not in json.dumps(notice) and '45' not in json.dumps(notice)


def test_revoked_session_closes_existing_socket(access_lab):
    app, headers, _=access_lab;app.state.live_check_seconds=.03
    with TestClient(app) as c,connect(c) as ws:
        ws.send_json({'ticket':ticket(c,headers[USERS[0]])});assert ws.receive_json()['type']=='ready'
        with app.state.session_factory() as db:
            db.execute(delete(AdminSession));db.commit()
        with pytest.raises(WebSocketDisconnect) as error:ws.receive_json()
        assert error.value.code==1008


def test_expired_account_closes_existing_socket_and_refuses_new_tickets(access_lab):
    from datetime import timedelta
    from alba_security.models import utc_now
    from alba_security.registration import RegisteredAdmin
    app, headers, _ = access_lab
    app.state.live_check_seconds = .03
    with TestClient(app) as client, connect(client) as ws:
        ws.send_json({'ticket': ticket(client, headers[USERS[0]])})
        assert ws.receive_json()['type'] == 'ready'
        with app.state.session_factory() as db:
            db.get(RegisteredAdmin, USERS[0]).account_expires_at = utc_now()-timedelta(seconds=1)
            db.commit()
        with pytest.raises(WebSocketDisconnect) as error:
            ws.receive_json()
        assert error.value.code == 1008
        assert client.post('/api/live-ticket', headers=headers[USERS[0]],
                           json={'origin': ORIGIN}).status_code == 401


def test_client_cannot_select_other_users_or_topics(access_lab):
    app, headers, _=access_lab
    with TestClient(app) as c,connect(c) as ws:
        ws.send_json({'ticket':ticket(c,headers[USERS[0]])});assert ws.receive_json()['type']=='ready'
        ws.send_json({'actor':USERS[1],'subscribe':'all'})
        with pytest.raises(WebSocketDisconnect):ws.receive_json()


def test_expired_ticket_and_foreign_extension_are_rejected(access_lab):
    app, headers, _=access_lab
    with TestClient(app) as c:
        value=ticket(c,headers[USERS[0]])
        for item in app.state.live_tickets.tickets.values():item.expires=0
        with connect(c) as ws:
            ws.send_json({'ticket':value})
            with pytest.raises(WebSocketDisconnect):ws.receive_json()
        value=ticket(c,headers[USERS[0]])
        with c.websocket_connect('/api/live',headers={'origin':'chrome-extension://'+'b'*32}) as ws:
            ws.send_json({'ticket':value})
            with pytest.raises(WebSocketDisconnect):ws.receive_json()


def test_frame_size_and_pending_ticket_capacity_are_bounded(access_lab):
    app, headers, _=access_lab
    with TestClient(app) as c:
        with connect(c) as ws:
            ws.send_text('x'*1025)
            with pytest.raises(WebSocketDisconnect):ws.receive_json()
        for _ in range(3):ticket(c,headers[USERS[0]])
        assert c.post('/api/live-ticket',headers=headers[USERS[0]],json={'origin':ORIGIN}).status_code==429


def test_ticket_store_expiry_replay_origin_and_capacity():
    from alba_security.live_updates import LiveTickets
    from fastapi import HTTPException
    store=LiveTickets()
    value=store.issue('actor-a',ORIGIN,{'Authorization':'Bearer dummy'})
    assert store.take(value,ORIGIN).actor=='actor-a'
    assert store.take(value,ORIGIN) is None
    store.release('actor-a')
    value=store.issue('actor-a',ORIGIN,{})
    assert store.take(value,'chrome-extension://'+'b'*32) is None
    value=store.issue('actor-a',ORIGIN,{})
    for item in store.tickets.values():item.expires=0
    assert store.take(value,ORIGIN) is None
    for _ in range(3):store.issue('actor-a',ORIGIN,{})
    with pytest.raises(HTTPException) as error:store.issue('actor-a',ORIGIN,{})
    assert error.value.status_code==429
    assert all(store.enter() for _ in range(64))
    assert store.enter() is False
    store.leave();assert store.enter() is True


def test_ticket_store_enforces_two_active_sockets_per_actor():
    from alba_security.live_updates import LiveTickets
    store=LiveTickets()
    values=[store.issue('actor-a',ORIGIN,{}) for _ in range(3)]
    assert store.take(values[0],ORIGIN)
    assert store.take(values[1],ORIGIN)
    assert store.take(values[2],ORIGIN) is None
    store.release('actor-a')
    assert store.take(store.issue('actor-a',ORIGIN,{}),ORIGIN)


@pytest.mark.parametrize('role',['normal_user','manager','administrator','head_administrator',None,'fake-owner'])
def test_ticket_store_route_grant_does_not_grant_global_access(role):
    from alba_security.permissions import allowed, ROLE_LABELS
    assert allowed(role,'POST','/api/live-ticket') == (role in ROLE_LABELS)
    assert not allowed(role,'DELETE','/api/live-ticket')


def test_mounted_monitoring_socket_uses_same_authorised_routes(access_lab):
    from fastapi import FastAPI
    app,headers,_=access_lab
    parent=FastAPI();parent.mount('/monitor',app)
    with TestClient(parent) as c:
        response=c.post('/monitor/api/live-ticket',headers=headers[USERS[0]],json={'origin':ORIGIN})
        assert response.status_code==200
        with c.websocket_connect('/monitor/api/live',headers={'origin':ORIGIN}) as ws:
            ws.send_json({'ticket':response.json()['ticket']})
            assert ws.receive_json()=={'type':'ready','protocol':1}
