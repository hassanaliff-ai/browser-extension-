import test from 'node:test';
import assert from 'node:assert/strict';
import {VERSION} from '../core.js';

// Execute the actual UI module and its registered DOM handlers. Chrome and the
// DOM are test doubles; this is not a claim of a live Chrome permission test.
const handlers={},calls=[],toast={hidden:true};
const app={innerHTML:'',addEventListener:(name,handler)=>handlers[name]=handler};
const main={focus(){}};
globalThis.location={protocol:'chrome-extension:',hash:'#devices'};
globalThis.window={history:{replaceState(){}},addEventListener(){}};
globalThis.document={body:{classList:{contains:()=>false},querySelectorAll:()=>[]},
 documentElement:{},querySelector:selector=>({'#app':app,'#toast':toast,'#main':main}[selector]),
 createTreeWalker:()=>({nextNode:()=>null})};
globalThis.NodeFilter={SHOW_TEXT:4};
globalThis.MutationObserver=class {observe(){}};
// Don't leave toast timers running or alter the standard test scheduler.
globalThis.setTimeout=()=>0;
const profile={username:'test-head',display_name:'Test Head',role:'head_administrator',role_label:'Head',
 can_write:['inventory'],views:['Devices','Extensions','My account'],
 inventory:{linked:false,pending:false,blocked:false,enrollment_required:false}};
let failConnect=false,permissionCalls=0,workerVersion=VERSION,workerCapabilities=['device-enrollment','chrome-inventory','device-access-choice'],reloads=0;
globalThis.chrome={runtime:{id:'a'.repeat(32),sendMessage:async message=>{
 calls.push(message);
 if(message.type==='PREFERENCES')return {ok:true,data:{language:'en',timeZone:'UTC'}};
 if(message.type==='STATE')return {ok:true,data:{profile:structuredClone(profile),version:workerVersion,capabilities:workerCapabilities}};
 if(message.type==='API')return {ok:true,data:[]};
 if(message.type==='CONNECT_DEVICE'){
  if(failConnect)return {ok:false,error:'The API is unavailable.'};
  profile.inventory.linked=true;profile.inventory.device_name='Windows Chrome';
  return {ok:true,data:{linked:true,pending:false,blocked:false,inventory_status:'permission_required'}};
 }
 if(message.type==='SYNC_INVENTORY')return {ok:true,data:{enabled_count:3,installed_count:5}};
 throw new Error('Unexpected message '+message.type);
},reload:()=>reloads++},permissions:{request:()=>{permissionCalls++;return Promise.resolve(true);}}};
globalThis.FormData=class {constructor(form){this.form=form;}*[Symbol.iterator](){yield* Object.entries(this.form.values??{});}};
document.addEventListener=()=>{};app.querySelector??=()=>null;app.querySelectorAll??=()=>[];
await import('../ui.js');

function submission(values={initial_access:'trusted'}) {
 const error={hidden:true,focus(){}},button={innerHTML:'Add this device',disabled:false,isConnected:true,
  setAttribute(){},removeAttribute(){},closest:()=>form};
 const form={dataset:{form:'device-connect'},values,reset(){},querySelector:selector=>selector==='.form-error'?error:button};
 return {form,error,button,event:{target:form,preventDefault(){}}};
}
async function clickSync() {
 const button={dataset:{action:'sync-inventory'},innerHTML:'Connect enabled Chrome extensions',isConnected:true,
 setAttribute(){},removeAttribute(){},closest:()=>null};
 await handlers.click({target:{closest:()=>button}});return button;
}

test('Devices renders the primary device form in the real UI module',()=>{
 assert.match(app.innerHTML,/data-form="device-connect"/);assert.match(app.innerHTML,/Add this device/);
 assert.doesNotMatch(app.innerHTML,/data-action="sync-inventory"/);
 assert.match(app.innerHTML,/type="radio" name="initial_access" value="trusted" required/);
 assert.match(app.innerHTML,/type="radio" name="initial_access" value="blocked" required/);
 assert.match(app.innerHTML,/Trusted device/);assert.match(app.innerHTML,/Blocked device/);
 assert(app.innerHTML.indexOf('name="initial_access"')<app.innerHTML.indexOf('type="submit"'));
});
test('The initial access choice is required before any worker connection message',async()=>{
 calls.length=0;const {event,error}=submission({});await handlers.submit(event);
 assert.equal(error.hidden,false);assert.match(error.textContent,/Choose Trusted device or Blocked device/);
 assert.equal(calls.some(call=>call.type==='CONNECT_DEVICE'),false);
});
test('Device submission reaches the worker without invoking any Chrome permission prompt',async()=>{
 calls.length=0;permissionCalls=0;
 chrome.permissions.request=()=>{permissionCalls++;throw new Error('Permission prompt failed');};
 const {event,button,error}=submission();await handlers.submit(event);
 assert(calls.some(call=>call.type==='CONNECT_DEVICE'));assert.equal(permissionCalls,0);
 assert.equal(error.hidden,true);assert.equal(button.disabled,false);
 assert.match(app.innerHTML,/data-action="sync-inventory"/);
 assert.match(toast.textContent,/Device connected/);
});
test('Optional device details and access choice are forwarded by the submit handler',async()=>{
 calls.length=0;await handlers.submit(submission({name:'Hasan Chrome',ip_address:'192.168.1.20',initial_access:'trusted'}).event);
 assert.deepEqual(calls.find(call=>call.type==='CONNECT_DEVICE'),{type:'CONNECT_DEVICE',name:'Hasan Chrome',ip_address:'192.168.1.20',initial_access:'trusted'});
});
test('Device-add API errors appear in the form and release the button',async()=>{
 failConnect=true;
 try {const {event,button,error}=submission();await handlers.submit(event);
  assert.equal(error.hidden,false);assert.equal(error.textContent,'The API is unavailable.');assert.equal(button.disabled,false);
 } finally {failConnect=false;}
});
test('Synchronous Chrome permission errors are visible and do not disable retry',async()=>{
 calls.length=0;chrome.permissions.request=()=>{throw new Error('Permission API failed');};
 const button=await clickSync();assert.equal(toast.textContent,'Permission API failed');assert.equal(button.disabled,false);
 assert.equal(calls.some(call=>call.type==='SYNC_INVENTORY'),false);
});
test('Declined permission keeps the connected device and explains retry',async()=>{
 calls.length=0;chrome.permissions.request=async()=>false;await clickSync();
 assert.match(toast.textContent,/device remains connected/);assert.equal(profile.inventory.linked,true);
 assert.equal(calls.some(call=>call.type==='SYNC_INVENTORY'),false);
});
test('Granted permission connects inventory through the dedicated worker message',async()=>{
 calls.length=0;let requested=false;
 chrome.permissions.request=()=>{requested=true;return Promise.resolve(true);};
 const pending=clickSync();assert.equal(requested,true);await pending;
 assert(calls.some(call=>call.type==='SYNC_INVENTORY'));assert.match(toast.textContent,/5 installed extensions synced: 3 enabled, 2 disabled/);
});
test('Missing permission API is reported with recovery instructions',async()=>{
 calls.length=0;chrome.permissions.request=undefined;await clickSync();
 assert.match(toast.textContent,/Reload ExtSecure and reopen/);assert.equal(calls.some(call=>call.type==='SYNC_INVENTORY'),false);
});
test('Stale extension tabs report how to reopen the live console',async()=>{
 const {send}=await import('../transport.js'),original=chrome.runtime.sendMessage;
 chrome.runtime.sendMessage=async()=>{throw new Error('Extension context invalidated.');};
 try {await assert.rejects(send({type:'STATE'}),/close this tab.*reopen the console/);}
 finally {chrome.runtime.sendMessage=original;}
});

test('An old worker hides unsupported device actions and offers direct restart',async()=>{
 workerVersion='0.6.0';workerCapabilities=[];calls.length=0;
 const button={dataset:{action:'refresh'},setAttribute(){},removeAttribute(){},closest:()=>null};
 await handlers.click({target:{closest:()=>button}});
 assert.match(app.innerHTML,/Console .*Worker 0\.6\.0/);
 assert.match(app.innerHTML,/data-action="restart-extension"/);
 assert.doesNotMatch(app.innerHTML,/data-form="device-connect"/);
 assert.doesNotMatch(app.innerHTML,/data-action="sync-inventory"/);
 assert.equal(calls.some(call=>call.type==='CONNECT_DEVICE'||call.type==='SYNC_INVENTORY'),false);
});
test('Restart uses Chrome runtime directly without another unsupported worker message',async()=>{
 calls.length=0;
 const button={dataset:{action:'restart-extension'},setAttribute(){},removeAttribute(){},closest:()=>null};
 await handlers.click({target:{closest:()=>button}});
 assert.equal(reloads,1);assert.equal(calls.length,0);assert.match(toast.textContent,/Reopen it from the Chrome extension icon/);
});
test('An unknown action becomes an actionable worker-update error',async()=>{
 const {send}=await import('../transport.js'),original=chrome.runtime.sendMessage;
 chrome.runtime.sendMessage=async()=>({ok:false,error:'Unknown extension action.'});
 try {await assert.rejects(send({type:'CONNECT_DEVICE'}),error=>error.code==='EXTENSION_UPDATE_REQUIRED'&&/Restart ExtSecure/.test(error.message));}
 finally {chrome.runtime.sendMessage=original;}
});
test('After worker update the device and inventory actions are restored',async()=>{
 workerVersion=VERSION;workerCapabilities=['device-enrollment','chrome-inventory','device-access-choice'];
 const button={dataset:{action:'refresh'},setAttribute(){},removeAttribute(){},closest:()=>null};
 await handlers.click({target:{closest:()=>button}});
 assert.match(app.innerHTML,/data-form="device-connect"/);assert.match(app.innerHTML,/data-action="sync-inventory"/);
 assert.doesNotMatch(app.innerHTML,/data-action="restart-extension"/);
});
test('A matching version without inventory capabilities is also detected as incompatible',async()=>{
 const {inventoryCompatibility}=await import('../transport.js');
 assert.equal(inventoryCompatibility({version:VERSION}).ready,false);
 assert.equal(inventoryCompatibility({version:VERSION,capabilities:['device-enrollment']}).ready,false);
 assert.equal(inventoryCompatibility({version:VERSION,capabilities:['device-enrollment','chrome-inventory']}).ready,false);
 assert.equal(inventoryCompatibility({version:VERSION,capabilities:['device-enrollment','chrome-inventory','device-access-choice']}).ready,true);
});

test('Blocked selection is forwarded before registration and shown as the chosen result',async()=>{
 const original=chrome.runtime.sendMessage;profile.inventory={linked:false,pending:false,blocked:false};calls.length=0;
 chrome.runtime.sendMessage=async message=>{
  if(message.type==='CONNECT_DEVICE'){
   calls.push(message);profile.inventory={linked:true,pending:false,blocked:true};
   return {ok:true,data:{blocked:true,pending:false,inventory_status:'blocked'}};
  }
  return original(message);
 };
 try {await handlers.submit(submission({initial_access:'blocked'}).event);
  assert.equal(calls.find(call=>call.type==='CONNECT_DEVICE').initial_access,'blocked');
  assert.match(toast.textContent,/Device added as blocked/);assert.doesNotMatch(app.innerHTML,/data-action="sync-inventory"/);
 } finally {chrome.runtime.sendMessage=original;profile.inventory={linked:true,pending:false,blocked:false};}
});

test('Reject hides and disables duration; approve restores it and preserves the selected duration',()=>{
 const field={hidden:false},duration={value:'168',disabled:false,required:true,closest:()=>field};
 const decision={value:'reject'};
 const form={dataset:{form:'access-review'},querySelector:selector=>selector==='[name="duration"]'?duration:decision};
 const event={target:{name:'decision',form,hasAttribute:()=>false,matches:()=>false}};
 handlers.change(event);
 assert.equal(field.hidden,true);assert.equal(duration.disabled,true);assert.equal(duration.required,false);
 decision.value='approve';handlers.change(event);
 assert.equal(field.hidden,false);assert.equal(duration.disabled,false);assert.equal(duration.required,true);
 assert.equal(duration.value,'168');
 decision.value='reject';handlers.change(event);
 assert.equal(field.hidden,true);assert.equal(duration.disabled,true);
});

test('Unrelated decision controls do not change the website duration',()=>{
 let queried=false;
 const form={dataset:{form:'policy-review'},querySelector(){queried=true;}};
 handlers.change({target:{name:'decision',form,hasAttribute:()=>false,matches:()=>false}});
 assert.equal(queried,false);
});

test('Inventory displays live connection status separately from blocking policy',async()=>{
 const original=chrome.runtime.sendMessage;
 chrome.runtime.sendMessage=async message=>message.type==='API'&&message.path==='/api/devices'?{ok:true,data:[
  {id:'online-device',name:'Online but blocked',registered:true,online:true,status:'Active',access_status:'Blocked',blocked:true,last_heartbeat:new Date().toISOString()},
  {id:'offline-device',name:'Offline trusted device',registered:true,online:false,status:'Offline',access_status:'Trusted'}
 ]}:original(message);
 const button={dataset:{action:'refresh'},innerHTML:'Refresh',isConnected:true,setAttribute(){},removeAttribute(){},closest:()=>null};
 try{
  await handlers.click({target:{closest:()=>button}});
  assert.match(app.innerHTML,/Last contact/);assert.match(app.innerHTML,/Offline trusted device/);assert.match(app.innerHTML,/Online but blocked/);assert.match(app.innerHTML,/Device access/);
  handlers.change({target:{name:'device_filter',value:'offline',hasAttribute:()=>false}});
  await new Promise(resolve=>setImmediate(resolve));
  // Management selectors may still list all devices; compare the actual device table.
  const table=app.innerHTML.slice(app.innerHTML.indexOf('<table'),app.innerHTML.indexOf('</table>'));
  assert.match(table,/Offline trusted device/);assert.doesNotMatch(table,/Online but blocked/);
 }finally{chrome.runtime.sendMessage=original;}
});


test('Already allowed inventory shows sync recovery instead of asking for permission again',async()=>{
 profile.inventory={linked:true,pending:false,blocked:false,management_permission:true,last_sync:null};
 const button={dataset:{action:'refresh'},setAttribute(){},removeAttribute(){},closest:()=>null};
 await handlers.click({target:{closest:()=>button}});
 assert.match(app.innerHTML,/Chrome inventory access is already allowed/);
 assert.match(app.innerHTML,/Sync Chrome extensions/);
 assert.doesNotMatch(app.innerHTML,/Device registration is complete. Allow Chrome inventory/);
 const original=chrome.permissions.request;let permissionChecks=0;chrome.permissions.request=()=>{permissionChecks++;return Promise.resolve(true);};calls.length=0;
 try{await clickSync();assert.equal(permissionChecks,1);assert(calls.some(call=>call.type==='SYNC_INVENTORY'));assert.match(toast.textContent,/5 installed extensions synced/);}
 finally{chrome.permissions.request=original;}
});

test('Revoked inventory access is visible even when historical inventory exists',async()=>{
 profile.inventory={linked:true,pending:false,blocked:false,management_permission:false,last_sync:'2026-10-22T10:00:00Z'};
 const button={dataset:{action:'refresh'},setAttribute(){},removeAttribute(){},closest:()=>null};
 await handlers.click({target:{closest:()=>button}});
 assert.match(app.innerHTML,/Permission required/);
 assert.match(app.innerHTML,/Click Connect Chrome extensions, then allow the Chrome permission prompt/);
 assert.doesNotMatch(app.innerHTML,/Chrome inventory access is already allowed/);
});

test('A stale allowed flag never skips a newly denied Chrome permission',async()=>{
 profile.inventory={linked:true,pending:false,blocked:false,management_permission:true};calls.length=0;
 const original=chrome.permissions.request;chrome.permissions.request=async()=>false;
 try{await clickSync();assert.equal(calls.some(c=>c.type==='SYNC_INVENTORY'),false);assert.match(toast.textContent,/device remains connected/);}
 finally{chrome.permissions.request=original;}
});

test('Unavailable inventory APIs offer explicit restart without silently reloading or unpairing',async()=>{
 profile.inventory={linked:true,pending:false,blocked:false,management_permission:true,management_api_available:false,last_sync:'2026-11-27T10:00:00Z'};
 const previousReloads=reloads;calls.length=0;
 const button={dataset:{action:'refresh'},setAttribute(){},removeAttribute(){},closest:()=>null};
 await handlers.click({target:{closest:()=>button}});
 assert.match(app.innerHTML,/Refresh Chrome inventory access/);assert.match(app.innerHTML,/data-action="restart-extension"/);
 assert.match(app.innerHTML,/saved inventory are retained/);assert.doesNotMatch(app.innerHTML,/data-action="sync-inventory"/);
 assert.equal(reloads,previousReloads);assert.equal(profile.inventory.linked,true);
});

test('A failed inventory sync refreshes worker capability state and exposes its recovery action',async()=>{
 const original=chrome.runtime.sendMessage,permission=chrome.permissions.request;
 profile.inventory={linked:true,pending:false,blocked:false,management_permission:true};calls.length=0;
 chrome.permissions.request=async()=>true;
 chrome.runtime.sendMessage=async message=>{
  if(message.type==='SYNC_INVENTORY'){
   profile.inventory.management_api_available=false;
   return {ok:false,error:'Chrome inventory API is unavailable. Restart ExtSecure.'};
  }
  return original(message);
 };
 try{await clickSync();assert.match(app.innerHTML,/data-action="restart-extension"/);assert.match(toast.textContent,/inventory API is unavailable/);}
 finally{chrome.runtime.sendMessage=original;chrome.permissions.request=permission;}
});

test('Device inventory hides scan counts and highest risk without removing sync or access controls',async()=>{
 profile.inventory={linked:true,pending:false,blocked:false,management_permission:true,management_api_available:true};
 const original=chrome.runtime.sendMessage;
 chrome.runtime.sendMessage=async message=>message.path==='/api/devices'?{ok:true,data:[{id:'device-test',name:'Demo Chrome',registered:true,status:'offline',scan_count:9,highest_severity:'Critical',last_sync:null}]}:original(message);
 try{
  await handlers.change({target:{name:'device_filter',value:'all',hasAttribute:()=>false}});
  await new Promise(resolve=>setImmediate(resolve));
  await handlers.click({target:{closest:()=>({dataset:{view:'devices'}})}});
  await new Promise(resolve=>setImmediate(resolve));
  assert.match(app.innerHTML,/Demo Chrome/);assert.match(app.innerHTML,/Last sync/);
  assert.doesNotMatch(app.innerHTML,/>Highest risk<|>Scans</);
 }finally{chrome.runtime.sendMessage=original;}
});
