import test from 'node:test';
import assert from 'node:assert/strict';
import {createLiveUpdates} from '../live-updates.js';
function lab(options={}){
 const sockets=[],timers=new Map(),labels=[],changes=[];let id=0;
 class FakeSocket{constructor(url){this.url=url;sockets.push(this);}send(data){this.sent=data;}close(){this.closed=true;}}
 const live=createLiveUpdates({ticket:async()=>({ticket:'one-use-test-ticket',url:'wss://extsecure-api-htg7.onrender.com/monitor/api/live'}),onStatus:x=>labels.push(x),onChange:()=>changes.push(true),WebSocketClass:FakeSocket,setTimer:(f,ms)=>{timers.set(++id,{f,ms});return id;},clearTimer:i=>timers.delete(i),...options});
 const tick=()=>new Promise(resolve=>setImmediate(resolve));
 return {live,sockets,timers,labels,changes,tick};
}
test('Ticket travels in first frame, never in connection URL; ready and change notify',async()=>{
 const l=lab();l.live.start();await l.tick();const s=l.sockets[0];s.onopen();
 assert(!s.url.includes('ticket'));assert.deepEqual(JSON.parse(s.sent),{ticket:'one-use-test-ticket'});
 s.onmessage({data:JSON.stringify({type:'ready',protocol:1})});assert.equal(l.labels.at(-1),'Live updates');
 s.onmessage({data:JSON.stringify({type:'changed'})});assert.equal(l.changes.length,2);l.live.stop();
});
test('Editing defers changes and flush refreshes once when editing ends',async()=>{
 let editing=true;const l=lab({canRefresh:()=>!editing});l.live.start();await l.tick();
 l.sockets[0].onmessage({data:'{"type":"changed"}'});assert.equal(l.changes.length,0);
 editing=false;l.live.flush();l.live.flush();assert.equal(l.changes.length,1);l.live.stop();
});
test('Stop cancels a delayed ticket and creates no connection after logout',async()=>{
 let resolve;const l=lab({ticket:()=>new Promise(r=>resolve=r)});l.live.start();l.live.stop();
 resolve({ticket:'late',url:'wss://example.com/monitor/api/live'});await l.tick();assert.equal(l.sockets.length,0);assert.equal(l.timers.size,0);
});
test('Disconnect falls back and schedules bounded retry; stop cancels it',async()=>{
 const l=lab();l.live.start();await l.tick();l.sockets[0].onclose({code:1006});
 assert.equal(l.labels.at(-1),'Periodic updates');assert([...l.timers.values()].some(t=>t.ms===1000));l.live.stop();assert.equal(l.timers.size,0);
});
test('Invalid frames and insecure endpoints do not become record content',async()=>{
 const l=lab();l.live.start();await l.tick();l.sockets[0].onmessage({data:'<script>bad</script>'});
 assert(l.sockets[0].closed);assert.equal(l.changes.length,0);l.live.stop();
 const bad=lab({ticket:async()=>({url:'ws://example.com/?ticket=secret',ticket:'secret'})});bad.live.start();await bad.tick();assert.equal(bad.sockets.length,0);bad.live.stop();
});
test('A silent socket triggers the heartbeat deadline and polling fallback',async()=>{
 const l=lab();l.live.start();await l.tick();l.sockets[0].onmessage({data:'{"type":"ready","protocol":1}'});
 [...l.timers.values()].find(t=>t.ms===25000).f();assert(l.sockets[0].closed);assert.equal(l.labels.at(-1),'Periodic updates');l.live.stop();
});

test('Disconnect clears deferred notices so fallback cannot be mislabeled live',async()=>{
 let editing=true;const l=lab({canRefresh:()=>!editing});l.live.start();await l.tick();
 l.sockets[0].onmessage({data:'{"type":"changed"}'});l.sockets[0].onclose({code:1006});
 editing=false;l.live.flush();assert.equal(l.changes.length,0);assert.equal(l.labels.at(-1),'Periodic updates');l.live.stop();
});
test('Policy rejection requests a fresh account check',async()=>{
 let checks=0;const l=lab({onDenied:()=>checks++});l.live.start();await l.tick();
 l.sockets[0].onclose({code:1008});assert.equal(checks,1);l.live.stop();
});
