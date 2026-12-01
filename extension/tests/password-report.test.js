import test from 'node:test';
import assert from 'node:assert/strict';
import {passwordFields,passwordRecoveryForm} from '../password-ui.js';
import {reportDocument,reportFilename,downloadReportDocument} from '../report-download.js';
import {safeApiPath} from '../core.js';

test('Recovery targets the existing username and requires matching strong passwords and a code',()=>{
 const body={username:' existing-user ',new_password:'private password 123',confirm:'private password 123',code:'123456'};
 assert.deepEqual(passwordFields(body),{username:'existing-user',new_password:body.new_password,code:'123456'});
 for(const change of [{confirm:'different'},{new_password:'short',confirm:'short'},{code:'not otp'},{username:'../other'}])assert.throws(()=>passwordFields({...body,...change}));
 assert.equal(safeApiPath('/api/admin/password/reset','POST'),true);
 assert.equal(safeApiPath('/api/admin/password/reset','GET'),false);
 assert.equal(safeApiPath('/api/admin/password/reset?username=other','POST'),false);
});
test('Signed-in password changes never accept a caller-selected account',()=>{
 const body={username:'other',current_password:'old',new_password:'private password 123',confirm:'private password 123',code:'123456'};
 assert.deepEqual(passwordFields(body,true),{current_password:'old',new_password:body.new_password,code:'123456'});
 assert.throws(()=>passwordFields({...body,current_password:''},true));
});
test('Recovery explains the retained account and never requests a new registration',()=>{
 const html=passwordRecoveryForm({username:'existing-user',field:label=>label,form:(name,fields)=>name+fields,notice:text=>text});
 assert.match(html,/password-reset/);assert.match(html,/authenticator/);assert.match(html,/do not register another account/);
 assert.doesNotMatch(html,/current_password|data-form="register"/);
});
test('Downloaded report preserves evidence, escapes content and has no active scripts or remote assets',()=>{
 const row={kind:'weekly',period:'2026-11-22',language:'en',narrative:{source:'verified_statistics',summary:'<script>bad()</script>',recommendations:['<img src=x onerror=bad()>']},stats:{alerts_total:0},alerts:[{id:'all-rows-retained'}]};
 const html=reportDocument(row);
 assert.match(html,/No LLM used/);assert.match(html,/&lt;script&gt;/);assert.match(html,/all-rows-retained/);
 assert.doesNotMatch(html,/<script|<img|<iframe|<link/);
 assert.match(html,/default-src 'none'/);assert.match(html,/does not prove safety/);
 assert.equal(reportFilename({...row,period:'../../private'}),'extsecure-weekly-------private-en.html');
 const ar=reportDocument({...row,language:'ar'});assert.match(ar,/lang="ar" dir="rtl"/);
});
test('Download action creates a local readable file and releases its object URL',async()=>{
 const before={document:globalThis.document,setTimeout:globalThis.setTimeout,create:URL.createObjectURL,revoke:URL.revokeObjectURL};
 const a={click(){this.clicked=true;}};let blob,revoked;
 try{
  globalThis.document={createElement:()=>a};globalThis.setTimeout=fn=>fn();
  URL.createObjectURL=value=>{blob=value;return 'blob:test-report';};URL.revokeObjectURL=value=>revoked=value;
  downloadReportDocument({kind:'monthly',period:'2026-11',body:'Saved report'});
  assert.equal(a.clicked,true);assert.equal(revoked,'blob:test-report');assert.equal(blob.type,'text/html;charset=utf-8');assert.match(await blob.text(),/Saved report/);
 }finally{globalThis.document=before.document;globalThis.setTimeout=before.setTimeout;URL.createObjectURL=before.create;URL.revokeObjectURL=before.revoke;}
});
