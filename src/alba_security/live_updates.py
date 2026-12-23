"""Authenticated change notices; existing HTTP handlers retain data authorisation.

No scan data or credentials are sent in notices. A bounded per-console watcher
compares authorised HTTP views every two seconds; it is not a database event bus.
"""
import asyncio
import hashlib
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass

import httpx
from fastapi import Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, ConfigDict, Field

from alba_security.permissions import allowed

ORIGIN = re.compile(r"chrome-extension://[a-p]{32}")
PATHS = ('/api/my/scans', '/api/access/requests', '/api/alerts',
         '/api/overview', '/api/admin/registrations')


class TicketRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    origin: str = Field(pattern=r'^chrome-extension://[a-p]{32}$')


@dataclass
class Ticket:
    actor: str
    origin: str
    headers: dict
    expires: float


class LiveTickets:
    def __init__(self):
        self.tickets = {}
        self.active = {}
        self.connections = 0
        self.lock = threading.Lock()

    def enter(self):
        with self.lock:
            if self.connections >= 64:
                return False
            self.connections += 1
            return True

    def leave(self):
        with self.lock:
            self.connections -= 1

    def issue(self, actor, origin, headers):
        with self.lock:
            now = time.monotonic()
            self.tickets = {k: v for k, v in self.tickets.items() if v.expires > now}
            if len(self.tickets) >= 256 or sum(t.actor == actor for t in self.tickets.values()) >= 3:
                raise HTTPException(429, 'Live connection capacity reached')
            value = secrets.token_urlsafe(32)
            self.tickets[hashlib.sha256(value.encode()).digest()] = Ticket(actor, origin, headers, now + 30)
            return value

    def take(self, value, origin):
        with self.lock:
            item = self.tickets.pop(hashlib.sha256(value.encode()).digest(), None)
            if not item or item.expires <= time.monotonic() or item.origin != origin:
                return None
            if sum(self.active.values()) >= 64 or self.active.get(item.actor, 0) >= 2:
                return None
            self.active[item.actor] = self.active.get(item.actor, 0) + 1
            return item

    def release(self, actor):
        with self.lock:
            self.active[actor] = max(0, self.active.get(actor, 0) - 1)
            if not self.active[actor]:
                del self.active[actor]


class LiveDenied(Exception):
    pass


async def authorised_snapshot(client):
    # Re-enter normal session, role, device and ownership checks on every cycle.
    me = await client.get('/api/admin/me')
    if me.status_code != 200:
        raise LiveDenied()
    role = me.json().get('role')
    result = {'profile': me.json()}
    for path in PATHS:
        if not allowed(role, 'GET', path):
            continue
        response = await client.get(path, params={'limit': 50})
        if response.status_code in (401, 403):
            raise LiveDenied()
        if response.status_code != 200 or len(response.content) > 256 * 1024:
            raise RuntimeError('Live snapshot unavailable')
        result[path] = response.json()
    return hashlib.sha256(json.dumps(result, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def install_live_updates(app, require_actor):
    tickets = LiveTickets()
    app.state.live_tickets = tickets
    app.state.live_check_seconds = 2.0
    app.state.live_lifetime_seconds = 900.0

    @app.post('/api/live-ticket')
    def live_ticket(body: TicketRequest, request: Request, actor=Depends(require_actor)):
        headers = {'Authorization': request.headers.get('authorization', '')}
        if request.headers.get('x-extsecure-device'):
            headers['X-ExtSecure-Device'] = request.headers['x-extsecure-device']
        return {'ticket': tickets.issue(actor, body.origin, headers), 'expires_in': 30}

    @app.websocket('/api/live')
    async def live(socket: WebSocket):
        origin = socket.headers.get('origin', '')
        # No cookies, credentials in URLs, arbitrary web origins or subscriptions.
        if socket.query_params or not ORIGIN.fullmatch(origin):
            await socket.close(code=1008)
            return
        if not tickets.enter():
            await socket.close(code=1013)
            return
        item = None
        try:
            await socket.accept()
            # Limit the pre-auth frame before parsing JSON.
            raw = await asyncio.wait_for(socket.receive_text(), timeout=5)
            if len(raw) > 1024:
                await socket.close(code=1008)
                return
            message = json.loads(raw)
            if not isinstance(message, dict) or set(message) != {'ticket'} or not isinstance(message['ticket'], str) or len(message['ticket']) > 128:
                await socket.close(code=1008)
                return
            item = tickets.take(message['ticket'], origin)
            if not item:
                await socket.close(code=1008)
                return
            # Internal ASGI calls: no external TCP, database pool held only by
            # the ordinary handlers. Same grants are applied in mounted apps.
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                         base_url='http://live.internal', headers=item.headers) as client:
                previous = await authorised_snapshot(client)
                await socket.send_json({'type': 'ready', 'protocol': 1})
                deadline = time.monotonic() + app.state.live_lifetime_seconds
                while time.monotonic() < deadline:
                    try:
                        frame = await asyncio.wait_for(socket.receive_text(), timeout=app.state.live_check_seconds)
                        # Server-driven channel: clients cannot choose actors,
                        # queries or topics, or keep it alive by flooding frames.
                        await socket.close(code=1008)
                        return
                    except asyncio.TimeoutError:
                        pass
                    current = await authorised_snapshot(client)
                    changed = current != previous
                    previous = current
                    await socket.send_json({'type': 'changed' if changed else 'heartbeat'})
                await socket.close(code=1000)
        except LiveDenied:
            await socket.close(code=1008)
        except WebSocketDisconnect:
            pass
        except RuntimeError:
            try:
                await socket.close(code=1011)
            except RuntimeError:
                pass
        except (ValueError, KeyError, TypeError, asyncio.TimeoutError, httpx.HTTPError):
            await socket.close(code=1008)
        finally:
            tickets.leave()
            if item:
                tickets.release(item.actor)
