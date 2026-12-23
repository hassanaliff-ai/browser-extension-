// Isolated Chromium regression checks; no real profile, accounts or provider calls.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import {fileURLToPath} from 'node:url';
const {chromium}=await import(process.env.EXTSECURE_PLAYWRIGHT_MODULE||'playwright');
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const fixtureTransport=`import {VERSION} from './core.js';
export const isExtension=false,previewNotice='';
export async function send(message){return window.testSend(message,VERSION);}
export const inventoryCompatibility=()=>null,workerUpdateError=()=>new Error('test'),restartExtension=()=>{};`;
const server=http.createServer(async(req,res)=>{
 try{
  const pathname=decodeURIComponent(new URL(req.url,'http://localhost').pathname),relative=pathname==='/'?'console.html':pathname.slice(1);
  const target=path.resolve(root,relative);if(!target.startsWith(root+path.sep))throw Error('bad path');
  const body=relative==='transport.js'?fixtureTransport:relative==='dashboard-intro.js'?'':await fs.readFile(target);
  res.setHeader('Content-Type',relative.endsWith('.js')?'text/javascript':relative.endsWith('.css')?'text/css':relative.endsWith('.html')?'text/html':'application/octet-stream');res.end(body);
 }catch{res.writeHead(404);res.end();}
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const url='http://127.0.0.1:'+server.address().port;
const browser=await chromium.launch({channel:'chrome',headless:true});
const page=await browser.newPage({viewport:{width:1440,height:850},reducedMotion:'reduce'});
const checks=[];const errors=[];page.on('pageerror',e=>errors.push(e.message));
const record=name=>{checks.push(name);console.log('PASS '+name);};
try{
 await page.route(/^https?:\/\/(?!127\.0\.0\.1)/,route=>route.abort());
 await page.addInitScript(()=>{
  window.testReads=0;window.testDelay=0;window.testFailure=false;window.testTotal=5;
  window.testProfile={username:'fixture-admin',display_name:'Fixture admin',role:'head_administrator',role_label:'Head of Administrator',can_manage_accounts:true,approvable_roles:['normal_user','manager','administrator'],views:['Overview','Scan history','Alerts','Downloaded-file checks','Accounts','Threat blocklist','My account','My file history']};
  window.testBlock={id:'host:'+'a'.repeat(64),target_display:'blocked.example',kind:'host',severity:'High',active:true,revision:3,case_id:'case-open',case_status:'open'};
  window.testRows=Array.from({length:100},(_,i)=>({id:'scan-'+i,target_display:(i%2?'alpha':'beta')+'-'+i+'.example',target_kind:'url',severity:'Low',score:0,completeness:'complete',created_at:new Date().toISOString()}));
  const sockets=[];
  window.WebSocket=class{constructor(){sockets.push(this);setTimeout(()=>this.onopen?.(),0);}send(){queueMicrotask(()=>this.onmessage?.({data:'{"type":"ready","protocol":1}'}));}close(){}};
  window.testPush=()=>sockets.at(-1)?.onmessage?.({data:'{"type":"changed"}'});
  window.testSend=async(message,version)=>{
   if(message.type==='PREFERENCES')return {language:'en',timeZone:'UTC',animations:false};
   if(message.type==='STATE')return {profile:structuredClone(window.testProfile),version,expires_at:null};
   if(message.type==='LIVE_TICKET')return {ticket:'isolated-fixture',url:'wss://example.invalid/live'};
   if(message.type==='HEALTH')return {status:'ready'};
   if(message.type==='API'){
    window.testReads++;if(window.testDelay)await new Promise(resolve=>setTimeout(resolve,window.testDelay));
    if(window.testFailure)throw Error('Isolated unavailable service');
    if(message.path==='/api/threat-blocks')return [structuredClone(window.testBlock)];
    if(message.path==='/api/threat-blocks/'+window.testBlock.id+'/release'){
     window.releaseCommand=message.body;window.testBlock.active=false;window.testBlock.revision++;return structuredClone(window.testBlock);
    }
    if(message.path==='/api/overview')return {total_scans:window.testTotal,high_risk:0,pending_alerts:0,devices:1,extensions:1,daily_activity:[],severity_counts:{Low:window.testTotal},recent_events:[]};
    if(['/api/scans','/api/my/scans'].includes(message.path))return structuredClone(window.testRows);
    if(message.path==='/api/alerts')return [{id:'alert-1',message:'Fixture alert',severity:'High',status:'open',created_at:new Date().toISOString()}];
    if(message.path==='/api/admin/accounts')return [{username:'fixture-user',role:'normal_user',role_label:'Normal user',access_active:true,account_expires_at:null}];
    return [];
   }
   throw Error('Unexpected fixture action');
  };
 });
 await page.goto(url+'/console.html#overview');await page.locator('.metrics').waitFor();
 await page.waitForFunction(()=>document.querySelector('[data-live-updates]')?.textContent==='Live updates');
 await page.evaluate(()=>{window.originalShell=document.querySelector('.workspace');window.originalSidebar=document.querySelector('.sidebar');window.originalMetric=document.querySelector('.metric');window.focusMoves=0;window.loadingFlashes=0;document.querySelector('#main').addEventListener('focus',()=>window.focusMoves++);new MutationObserver(records=>{for(const r of records)for(const n of r.addedNodes)if(n.nodeType===1&&(n.matches('.pending,.workspace')||n.querySelector('.pending')))window.loadingFlashes++;}).observe(document.querySelector('#app'),{childList:true,subtree:true});window.testTotal=6;window.testPush();});
 await page.waitForFunction(()=>document.querySelector('.metric strong')?.textContent==='6');
 assert.deepEqual(await page.evaluate(()=>({shell:window.originalShell===document.querySelector('.workspace'),sidebar:window.originalSidebar===document.querySelector('.sidebar'),metric:window.originalMetric===document.querySelector('.metric'),focus:window.focusMoves,flashes:window.loadingFlashes})),{shell:true,sidebar:true,metric:true,focus:0,flashes:0});record('Changed counts update without shell replacement, skeleton or focus movement');
 await page.evaluate(()=>{window.contentChanges=0;new MutationObserver(records=>window.contentChanges+=records.length).observe(document.querySelector('#content'),{attributes:true,childList:true,subtree:true,characterData:true});window.testPush();});await page.waitForTimeout(150);
 assert.equal(await page.evaluate(()=>window.contentChanges),0);record('Unchanged data does not mutate the content DOM');
 await page.locator('[data-view="history"]').click();await page.locator('#filter').waitFor();
 await page.locator('#filter').fill('alpha');await page.locator('[name="chart_severity"]').selectOption('Low');
 await page.locator('#filter').focus();await page.evaluate(()=>{const f=document.querySelector('#filter');f.setSelectionRange(1,3);window.originalSearch=f;window.anchorRow=document.querySelector('tr[data-live-key="scan-51"]');window.scrollTo(0,window.anchorRow.getBoundingClientRect().top+scrollY-160);window.anchorTop=window.anchorRow.getBoundingClientRect().top;window.testRows.unshift({id:'new-scan',target_display:'alpha-new.example',target_kind:'url',severity:'Low',score:0,completeness:'complete',created_at:new Date().toISOString()});window.testPush();});
 await page.waitForFunction(()=>document.querySelector('#filter-count')?.textContent.startsWith('51 / 101'));
 const preserved=await page.evaluate(()=>({same:window.originalSearch===document.querySelector('#filter'),focus:document.activeElement===window.originalSearch,value:window.originalSearch.value,start:window.originalSearch.selectionStart,end:window.originalSearch.selectionEnd,severity:document.querySelector('[name="chart_severity"]').value,anchor:Math.abs(window.anchorRow.getBoundingClientRect().top-window.anchorTop),rows:document.querySelectorAll('#records-table tbody tr').length}));
 assert.deepEqual({...preserved,anchor:0},{same:true,focus:true,value:'alpha',start:1,end:3,severity:'Low',anchor:0,rows:51});assert(preserved.anchor<=2,JSON.stringify(preserved));record('Search, chart filters, caret, focused control and reading position survive inserted rows');
 await page.locator('[data-view="alerts"]').click();await page.locator('[name="reason"]').fill('My unfinished investigation notes');
 await page.evaluate(()=>{window.originalReason=document.querySelector('[name="reason"]');window.testPush();});
 await page.waitForTimeout(200);
 assert(await page.evaluate(()=>window.originalReason===document.querySelector('[name="reason"]')&&window.originalReason.value==='My unfinished investigation notes'&&document.activeElement===window.originalReason));record('Live changes defer while a user edits an unfinished decision');
 await page.locator('[data-view="overview"]').click();await page.locator('.metrics').waitFor();
 await page.evaluate(()=>{window.testDelay=250;window.testTotal=99;window.testPush();});
 await page.locator('[data-view="files"]').click();await page.locator('[data-form="file-scan"]').waitFor();await page.waitForTimeout(350);
 assert(await page.locator('[data-form="file-scan"]').isVisible());assert.equal(await page.locator('#content .metrics').count(),0);record('A late background response cannot overwrite a newer navigation');
 await page.evaluate(()=>{window.testDelay=0;});await page.locator('[data-view="overview"]').click();await page.locator('.metrics').waitFor();
 await page.evaluate(()=>{window.testFailure=true;window.testPush();});await page.waitForTimeout(150);
 assert(await page.locator('.metrics').isVisible());assert.equal(await page.locator('#content .pending').count(),0);record('An unavailable background read leaves the current workspace visible');
 await page.evaluate(()=>{window.testFailure=false;});await page.locator('[data-nav-group="Govern"] > summary').click();await page.locator('[data-view="accounts"]').click();await page.getByText('Change account validity',{exact:true}).click();await page.locator('dialog[open]').waitFor();
 await page.locator('dialog[open] [name="reason"]').fill('Keep my review notes while the live update arrives');
 await page.evaluate(()=>{window.openDialog=document.querySelector('dialog[open]');window.testPush();});await page.waitForTimeout(150);
 assert(await page.evaluate(()=>window.openDialog===document.querySelector('dialog[open]')&&window.openDialog.querySelector('[name="reason"]').value==='Keep my review notes while the live update arrives'));record('An open decision dialog and its draft remain intact');
 await page.locator('dialog[open]').press('Escape');await page.locator('[data-nav-group="Monitor"] > summary').click();await page.locator('[data-view="overview"]').click();await page.locator('.metrics').waitFor();
 await page.locator('[data-nav-group="Investigate"] > summary').click();await page.locator('[data-view="blocks"]').click();
 await page.locator('summary').filter({hasText:'Remove block'}).click();await page.locator('dialog[open]').waitFor();
 await page.locator('dialog[open] [name="reason"]').fill('Reviewed destination and approved direct removal');
 await page.locator('dialog[open] button[type="submit"]').click();
 assert.equal(await page.evaluate(()=>window.releaseCommand),undefined);record('Direct block removal requires confirmation before submitting');
 await page.locator('dialog[open] [name="confirmed"]').check();await page.locator('dialog[open] button[type="submit"]').click();
 await page.getByText('released',{exact:true}).waitFor();
 assert.deepEqual(await page.evaluate(()=>window.releaseCommand),{reason:'Reviewed destination and approved direct removal',confirmed:true,expected_revision:3});
 assert.equal(await page.evaluate(()=>window.testBlock.case_status),'open');record('Row removal sends reason, confirmation and revision while the investigation remains open');
 await page.locator('[data-nav-group="Monitor"] > summary').click();await page.locator('[data-view="overview"]').click();await page.locator('.metrics').waitFor();
 await page.evaluate(()=>{window.testProfile=null;window.testPush();});await page.locator('[data-form="login"]').waitFor();
 assert.equal(await page.locator('.metrics').count(),0);record('Revoked sign-in still removes the protected workspace');
 assert.deepEqual(errors,[]);record('No uncaught browser errors');
 console.log(JSON.stringify({passed:true,checks:checks.length}));
}finally{await browser.close();await new Promise(resolve=>server.close(resolve));}
