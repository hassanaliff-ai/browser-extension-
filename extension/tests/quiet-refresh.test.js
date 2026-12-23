import test from 'node:test';
import assert from 'node:assert/strict';
import {QUIET_PATHS,readQuietSnapshot,sameAccess,refreshStamp} from '../quiet-refresh.js';
test('Quiet snapshots fetch only the authorised inputs needed by the current view',async()=>{
 const calls=[];const state={profile:{username:'user',role:'normal_user',views:['My file history']}};
 const snapshot=await readQuietSnapshot('myhistory',{readState:async()=>state,read:async path=>{calls.push(path);return [{id:'own-scan'}];},readHealth:()=>{throw Error('Not needed');}});
 assert.deepEqual(calls,['my/scans']);assert.equal(snapshot.reads.get('my/scans')[0].id,'own-scan');assert.equal(snapshot.state,state);
});
test('A failed background read cannot produce a partial successful snapshot',async()=>{
 await assert.rejects(readQuietSnapshot('accounts',{readState:async()=>({}),read:async path=>{if(path.endsWith('accounts'))throw Error('offline');return [];}}),/offline/);
});
test('Access health is pre-fetched and snapshot fingerprints detect real changes',async()=>{
 let rows=[];const options={readState:async()=>({profile:{username:'admin'}}),read:async()=>rows,readHealth:async()=>({status:'ready'})};
 const first=await readQuietSnapshot('access',options),same=await readQuietSnapshot('access',options);
 assert.equal(first.fingerprint,same.fingerprint);assert.equal(first.health.status,'ready');
 rows=[{id:'new'}];assert.notEqual((await readQuietSnapshot('access',options)).fingerprint,first.fingerprint);
});
test('A navigation, selection or account change invalidates a late refresh',()=>{
 const stamp=refreshStamp('alerts',1,'alert-a','','user');
 for(const args of [['history',1,'alert-a','','user'],['alerts',2,'alert-a','','user'],['alerts',1,'alert-b','','user'],['alerts',1,'alert-a','','other']])assert.notEqual(refreshStamp(...args),stamp);
 const profile={username:'admin',role:'administrator',views:['Alerts']};
 assert(sameAccess(profile,{...profile}));assert(!sameAccess(profile,{...profile,role:'normal_user'}));assert(!sameAccess(profile,{...profile,views:[]}));assert(!sameAccess(profile,null));
});
