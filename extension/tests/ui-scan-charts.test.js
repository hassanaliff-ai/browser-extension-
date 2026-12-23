import test from 'node:test';
import assert from 'node:assert/strict';
import {VERSION} from '../core.js';
const handlers={},calls=[];
const app={innerHTML:'',addEventListener:(name,handler)=>{const previous=handlers[name];handlers[name]=async event=>{await previous?.(event);return handler(event);};},querySelector:s=>elements[s]??null};
const elements={'#app':app,'#main':{focus(){}},'#toast':{},'#scan-severity-chart':{},'#records-table':{},'#filter-count':{},'#filter-empty':{},'#filter':{id:'filter',value:''},'[name="chart_days"]':{name:'chart_days',value:'all'},'[name="chart_kind"]':{name:'chart_kind',value:'all'},'[name="chart_severity"]':{name:'chart_severity',value:'all'}};
globalThis.location={protocol:'chrome-extension:',hash:'#myhistory'};
globalThis.window={history:{replaceState(){}},addEventListener(){}};
globalThis.document={body:{classList:{contains:()=>false},querySelectorAll:()=>[]},documentElement:{},querySelector:s=>elements[s]??null,createTreeWalker:()=>({nextNode:()=>null})};
globalThis.NodeFilter={SHOW_TEXT:4};globalThis.MutationObserver=class{observe(){}};globalThis.setTimeout=()=>0;
const now=Date.now(),rows=[{id:'a',target_kind:'url',target_display:'alpha.example',severity:'High',score:60,completeness:'complete',created_at:new Date(now-86400000).toISOString()},{id:'b',target_kind:'download',target_display:'older-hash',severity:'Low',score:0,completeness:'complete',created_at:new Date(now-32*86400000).toISOString()},{id:'c',target_kind:'hash',target_display:'unknown-hash',severity:'Unknown',score:null,completeness:'unknown',created_at:new Date(now-2*86400000).toISOString()}];
globalThis.chrome={runtime:{id:'a'.repeat(32),sendMessage:async message=>{
 calls.push(message);
 if(message.type==='PREFERENCES')return {ok:true,data:{language:'en',timeZone:'UTC'}};
 if(message.type==='STATE')return {ok:true,data:{version:VERSION,profile:{username:'local-user',role:'normal_user',role_label:'Normal user',views:['My file history'],inventory:{linked:true}}}};
 if(message.path==='/api/my/scans')return {ok:true,data:rows};
 throw new Error('Unexpected API request');
}}};
document.addEventListener=()=>{};app.querySelector??=()=>null;app.querySelectorAll??=()=>[];
await import('../ui.js');
function resetFilters(){for(const name of ['chart_days','chart_kind','chart_severity'])elements[`[name="${name}"]`].value='all';elements['#filter'].value='';}

test('Personal history renders the distribution and filters from its authorized records',()=>{
 assert.match(app.innerHTML,/Your returned scan records/);assert.match(app.innerHTML,/3 recorded scans/);
 for(const row of rows)assert.match(app.innerHTML,new RegExp(row.target_display));
 assert.match(app.innerHTML,/name="chart_days"/);assert.match(app.innerHTML,/name="chart_kind"/);
});
test('Time and kind selectors update the actual table and chart together without requesting more data',async()=>{
 resetFilters();const before=calls.length;
 elements['[name="chart_days"]'].value='7';elements['[name="chart_kind"]'].value='download';
 await handlers.change({target:elements['[name="chart_kind"]']});
 assert.match(elements['#records-table'].innerHTML,/unknown-hash/);assert.doesNotMatch(elements['#records-table'].innerHTML,/alpha.example|older-hash/);
 assert.match(elements['#scan-severity-chart'].innerHTML,/Unknown: 1 of 1/);
 assert.equal(elements['#filter-count'].textContent,'1 / 3 returned scans match');assert.equal(calls.length,before);
});
test('Search intersects chart filters and an empty result never changes underlying records',async()=>{
 resetFilters();elements['#filter'].value='alpha';await handlers.input({target:elements['#filter']});
 assert.match(elements['#scan-severity-chart'].innerHTML,/High: 1 of 1/);
 elements['#filter'].value='no-matches';await handlers.input({target:elements['#filter']});
 assert.equal(elements['#filter-empty'].hidden,false);assert.match(elements['#scan-severity-chart'].innerHTML,/No recorded scans/);
 assert.equal(rows.length,3);assert.equal(rows[2].score,null);
});
test('A normal account cannot use chart navigation to request global scan history',async()=>{
 await handlers.click({target:{closest:()=>({dataset:{view:'history'}})}});
 assert.equal(calls.some(c=>c.path==='/api/scans'),false);
 assert.match(elements['#toast'].textContent,/not available for your assigned role/);
});
