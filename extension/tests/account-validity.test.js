import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {accountValidityBody,accountValidityChangeBody,accountValidityText,updateAccountValidity,resetAccountValidity} from '../account-validity.js';
const now=Date.parse('2026-12-10T00:00:00Z');

test('Unlimited explicitly sends null and ignores an old date',()=>{
 assert.deepEqual(accountValidityBody({account_validity:'unlimited',account_expires_at:'2000-01-01T00:00'},now),{account_expires_at:null});
});

test('Timed approval converts the device-local date to an explicit UTC timestamp',()=>{
 const value='2027-01-02T15:30';
 assert.deepEqual(accountValidityBody({account_validity:'until',account_expires_at:value},now),{account_expires_at:new Date(value).toISOString()});
 const script=`import {accountValidityBody} from ${JSON.stringify(new URL('../account-validity.js',import.meta.url).href)};process.stdout.write(JSON.stringify(accountValidityBody({account_validity:'until',account_expires_at:'2027-01-02T15:30'},${now})));`;
 const valueInBahrain=JSON.parse(execFileSync(process.execPath,['--input-type=module','-e',script],{env:{...process.env,TZ:'Asia/Riyadh'},encoding:'utf8'}));
 assert.equal(valueInBahrain.account_expires_at,'2027-01-02T12:30:00.000Z');
});

test('An explicit selection and a real future calendar time are required',()=>{
 for(const value of ['',undefined,'tomorrow','2020-01-01T12:00','2027-02-30T12:00','2027-01-02T15:30Z']){
  assert.throws(()=>accountValidityBody({account_validity:'until',account_expires_at:value},now));
 }
 assert.throws(()=>accountValidityBody({},now));
});

test('Existing validity changes require deliberate confirmation and a reason',()=>{
 const good={account_validity:'unlimited',confirmed:'on',reason:'Renewed responsibilities were verified'};
 assert.deepEqual(accountValidityChangeBody(good),{account_expires_at:null,confirmed:true,reason:good.reason});
 for(const change of [{confirmed:false},{confirmed:'false'},{reason:'short'},{reason:' '.repeat(20)}])assert.throws(()=>accountValidityChangeBody({...good,...change}));
});

test('Account tables distinguish unlimited, timed, expired and malformed values',()=>{
 const format=value=>'date '+value;
 assert.equal(accountValidityText({},format,now),'Unlimited (no expiry)');
 assert.match(accountValidityText({account_expires_at:'2027-01-01T00:00:00Z'},format,now),/^Expires: date/);
 assert.match(accountValidityText({account_expires_at:'2026-12-10T00:00:00Z'},format,now),/^Expired: date/);
 assert.equal(accountValidityText({account_expires_at:'bad'},format,now),'Validity unavailable');
});

test('Reject hides and disables validity; changing the selected person clears the old expiry',()=>{
 const label={hidden:false},wrapper={hidden:true};
 const choice={value:'until',closest:()=>label},expiry={value:'2027-01-01T12:00',closest:()=>wrapper},decision={value:'approve'};
 const form={dataset:{form:'account-review'},querySelector:s=>({'[name="account_validity"]':choice,'[name="account_expires_at"]':expiry,'[name="decision"]':decision}[s])};
 updateAccountValidity(form);assert.equal(expiry.required,true);assert.equal(wrapper.hidden,false);
 decision.value='reject';updateAccountValidity(form);assert.equal(choice.disabled,true);assert.equal(expiry.disabled,true);assert.equal(expiry.required,false);assert.equal(label.hidden,true);
 decision.value='approve';resetAccountValidity(form);assert.equal(choice.value,'');assert.equal(expiry.value,'');assert.equal(choice.required,true);assert.equal(expiry.disabled,true);
});
