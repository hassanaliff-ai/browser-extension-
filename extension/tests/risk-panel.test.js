import test from 'node:test';
import assert from 'node:assert/strict';
import {riskPanel} from '../risk-panel.js';

test('shows backend score and supplied contributions separately from provider counts',()=>{
 const html=riskPanel({target_kind:'url',score:45,severity:'Medium',completeness:'complete',findings:[{title:'Suspicious URL',points:30},{title:'Newly registered domain',points:15}]});
 assert.match(html,/45<span> \/ 100/);assert.match(html,/30 points/);assert.match(html,/15 points/);
 assert.match(html,/Risk score based on reputation and domain-age evidence/);assert.doesNotMatch(html,/This is not a percentage chance/);
});
test('unknown and absent scores never become a zero or a full meter',()=>{
 for(const score of [null,undefined,'0',NaN,-1,101]){
  const html=riskPanel({score,severity:'Low'});assert.match(html,/valid backend score is unavailable/);assert.doesNotMatch(html,/<svg/);
 }
});
test('explicit backend zero is preserved without a safety guarantee',()=>{
 const html=riskPanel({score:0,severity:'Low',completeness:'complete'});
 assert.match(html,/0<span> \/ 100/);assert.match(html,/Low does not guarantee safety/);
});
test('partial and unspecified evidence coverage stays visible',()=>{
 for(const completeness of ['partial',undefined]){
  const html=riskPanel({score:15,severity:'Low',completeness,unknown_codes:['malicious_url']});
  assert.match(html,/Incomplete/);assert.match(html,/Unavailable checks: malicious_url/);
 }
});
test('HTML and SVG payloads in server text are escaped',()=>{
 const html=riskPanel({score:45,severity:'Medium',findings:[{title:'<img src=x onerror=alert(1)>',points:'90" onload="alert(1)'}],unknown_codes:['<script>attack()</script>']});
 assert.doesNotMatch(html,/<img|<script|onload="/);assert.match(html,/&lt;img/);assert.match(html,/Points not provided/);
});
test('does not recalculate severity or invent points from known signal names',()=>{
 const html=riskPanel({score:27,severity:'Medium',findings:[{code:'malicious_url'}]});
 assert.match(html,/27<span>/);assert.match(html,/>Medium</);assert.match(html,/Points not provided/);assert.doesNotMatch(html,/80 points/);
});
test('unrecognised severity is treated as unavailable without interpolating it into CSS',()=>{
 const html=riskPanel({score:50,severity:'"><script>bad()</script>'});
 assert.match(html,/policy-unknown/);assert.doesNotMatch(html,/<script/);
});
