import test from 'node:test';
import assert from 'node:assert/strict';
import {threatRule,threatHost,containThreat,reconcileThreatHost,restoreThreatRules,applyReviewedBlock} from '../threat-containment.js';
import {safeApiPath} from '../core.js';
import {scanEvidenceExport} from '../evidence-export.js';
let local={},rules=[],updates=[],grants=0;
const reset=()=>{local={};rules=[];updates=[];grants=0;globalThis.chrome={storage:{local:{get:async()=>structuredClone(local),set:async v=>Object.assign(local,structuredClone(v))},session:{set:async v=>updates.push(v)}},declarativeNetRequest:{getDynamicRules:async()=>structuredClone(rules),updateDynamicRules:async({removeRuleIds,addRules})=>{rules=rules.filter(r=>!removeRuleIds.includes(r.id));rules.push(...structuredClone(addRules));}},runtime:{getURL:p=>'chrome-extension://test/'+p},tabs:{query:async()=>[{id:4,url:'https://danger.example/private?secret=1'},{id:5,url:'https://safe.example/'}],update:async(id,data)=>updates.push({id,...data})}};};
const result=(severity='High',kind='url')=>({severity,target_kind:kind,containment:{id:(kind==='url'?'host:':'file:')+'a'.repeat(64),kind:kind==='url'?'host':'file',fingerprint:'a'.repeat(64),active:true,severity,scan_id:'test-scan'}});
const clear=async()=>{grants++;};
test('Threat rules outrank temporary approvals and match both protocols and every path',()=>{const r=threatRule('danger.example',50000);assert.ok(r.priority>100);for(const u of ['http://danger.example/a','https://danger.example:8443/b?x=1'])assert.ok(new RegExp(r.condition.regexFilter,'i').test(u));});
test('Threat matching cannot escape into a lookalike host or a child domain',()=>{const r=threatRule('danger.example',50000);for(const u of ['https://dangerXexample/','https://danger.example.evil/','https://child.danger.example/'])assert.equal(new RegExp(r.condition.regexFilter).test(u),false);});
test('Host normalization strips paths, secrets and trailing dots',()=>{assert.equal(threatHost('https://DANGER.example./secret?key=1#private'),'danger.example');assert.throws(()=>threatHost('file:///x'));});
test('High risk clears live grants, saves the block and redirects affected tabs',async()=>{reset();assert.equal((await containThreat(result(),'https://danger.example/a',clear)).blocked,true);assert.equal(grants,1);assert.equal(rules.length,2);assert.equal(updates.find(r=>r.id===4).url,'chrome-extension://test/blocked.html');assert.equal(updates.some(r=>r.id===5),false);assert.equal(JSON.stringify(local).includes('secret'),false);});
test('Critical results receive the same immediate containment',async()=>{reset();await containThreat(result('Critical'),'https://danger.example/',clear);assert.equal(rules[1].action.type,'block');assert.ok(rules[1].condition.resourceTypes.includes('xmlhttprequest'));});
test('Repeated evidence does not duplicate browser threat rules',async()=>{reset();await containThreat(result(),'https://danger.example/',clear);await containThreat(result(),'https://danger.example/b',clear);assert.equal(local.threatContainment.length,1);assert.equal(rules.length,2);});
test('Medium and Unknown results do not produce false high-risk blocks',async()=>{reset();for(const severity of ['Low','Medium','Unknown'])assert.deepEqual(await containThreat({severity},'https://safe.example/',clear),{blocked:false});assert.equal(grants,0);assert.equal(rules.length,0);});
test('A lower latest score cannot implicitly release an active threat block',async()=>{reset();const r=result();r.severity='Low';await containThreat(r,'https://danger.example/',clear);assert.equal(rules.length,2);});
test('File hash containment stores no file bytes and does not claim OS quarantine',async()=>{reset();const outcome=await containThreat(result('Critical','download'),undefined,clear);assert.equal(outcome.scope,'file_hash');assert.equal(rules.length,0);assert.equal(local.threatContainment[0].host,null);});
test('Worker restart restores persistent threat rules',async()=>{reset();await containThreat(result(),'https://danger.example/',clear);rules=[];await restoreThreatRules();assert.equal(rules.length,2);});
test('Reviewed release immediately removes local rules and reactivation restores them',async()=>{
 reset();const block=result().containment;await containThreat(result(),'https://danger.example/',clear);
 await applyReviewedBlock({...block,active:false});assert.equal(rules.length,0);
 await applyReviewedBlock({...block,active:true});assert.equal(rules.length,2);
});
test('Only a backend-confirmed release removes a local hostname block',async()=>{reset();await containThreat(result(),'https://danger.example/',clear);await reconcileThreatHost('https://danger.example/',true);assert.equal(rules.length,2);await reconcileThreatHost('https://danger.example/',false);assert.equal(rules.length,0);});
test('Block routes are narrow and evidence export excludes secrets and local hosts',()=>{assert.ok(safeApiPath('/api/threat-blocks'));assert.ok(safeApiPath('/api/threat-blocks/host:'+'a'.repeat(64)+'/release','POST'));assert.equal(safeApiPath('/api/threat-blocks/../../release','POST'),false);const exported=scanEvidenceExport({id:'scan',token:'PRIVATE',target:'https://private/a',containment:{host:'private',active:true},findings:[{title:'Threat',detail:'private data',points:80}]});assert.equal(JSON.stringify(exported).includes('PRIVATE'),false);assert.equal(JSON.stringify(exported).includes('private'),false);});

test('One tab disappearing cannot stop containment of the remaining threat tabs',async()=>{
 reset();const attempted=[];
 chrome.tabs.query=async()=>[{id:4,url:'https://danger.example/first'},{id:5,url:'https://danger.example/second'}];
 chrome.tabs.update=async id=>{attempted.push(id);if(id===4)throw new Error('No tab with id: 4');};
 const protection=await containThreat(result('Critical'),'https://danger.example/',clear);
 assert.deepEqual(attempted,[4,5]);assert.equal(rules.length,2);assert.equal(protection.blocked,true);assert.equal(protection.redirect_failures,1);assert.match(protection.warning,/Close those tabs/);
});
test('File containment cannot interpret a supplied file name as a website',async()=>{
 reset();const protection=await containThreat(result('Critical','download'),'suspicious-file.pdf',clear);
 assert.equal(protection.scope,'file_hash');assert.equal(rules.length,0);assert.equal(local.threatContainment[0].host,null);
});

test('A temporary approval cleanup failure cannot prevent the persistent threat block',async()=>{
 reset();const protection=await containThreat(result('Critical'),'https://danger.example/',async()=>{throw new Error('Chrome transient cleanup failure');});
 assert.equal(rules.length,2);assert.equal(local.threatContainment.length,1);assert.equal(protection.blocked,true);assert.match(protection.warning,/finish clearing earlier approvals/);assert(updates.some(r=>r.id===4));
});
test('A tab-query failure leaves persistent containment installed and reports the limitation',async()=>{
 reset();chrome.tabs.query=async()=>{throw new Error('Chrome tab query unavailable');};
 const protection=await containThreat(result(),'https://danger.example/',clear);
 assert.equal(rules.length,2);assert.equal(protection.blocked,true);assert.match(protection.warning,/open tabs/);
});
