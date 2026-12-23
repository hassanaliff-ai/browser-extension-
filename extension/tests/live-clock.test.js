import test from 'node:test';
import assert from 'node:assert/strict';
import {updateLiveClock} from '../live-clock.js';
import {roleCanWrite,safeApiPath} from '../core.js';
import {visitLease} from '../access.js';
test('Live date advances from the current clock without replacing historical dates',()=>{
 const clock={};const root={querySelectorAll:()=>[clock]};
 updateLiveClock(root,Date.UTC(2027,0,2,6));assert.equal(clock.dateTime,'2027-01-02T06:00:00.000Z');
 const first=clock.textContent;updateLiveClock(root,Date.UTC(2027,0,2,6,1));assert.notEqual(clock.textContent,first);
});
test('Account validity and threat blocks have separate role permissions',()=>{
 for(const role of ['head_administrator','administrator','manager','normal_user']){
  assert.equal(roleCanWrite({role},'account-validity'),['head_administrator','administrator'].includes(role));
  assert.equal(roleCanWrite({role},'blocks'),role!=='normal_user');
 }
 assert(safeApiPath('/api/threat-blocks/host:'+'a'.repeat(64)+'/reactivate','POST'));
});
test('No session timeout does not remove the bounded website visit lease',()=>{
 const now=Date.now();assert.equal(visitLease({kind:'whitelist',permanent:true},{expires_at:null},now),now+120000);
 assert.throws(()=>visitLease({kind:'temporary',expires_at:new Date(now-1).toISOString()},{expires_at:null},now));
});
