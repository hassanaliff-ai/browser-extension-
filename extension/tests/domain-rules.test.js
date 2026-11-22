import test from 'node:test';
import assert from 'node:assert/strict';
import {domainBoundary,PUBLIC_SUFFIX_VERSION} from '../domain-boundary.js';
import {scoreUrlLocally,LOCAL_RULE_POLICY} from '../inline-score.js';

const boundaries=[
 ['login.paypa1.com','paypa1.com','paypa1'],
 ['login.paypa1.co.uk','paypa1.co.uk','paypa1'],
 ['a.b.example.com.au','example.com.au','example'],
 ['login.paypa1.github.io','paypa1.github.io','paypa1'],
 ['a.b.ck','a.b.ck','a'], // wildcard *.ck
 ['login.www.ck','www.ck','www'], // exception !www.ck
 ['a.city.kawasaki.jp','city.kawasaki.jp','city'],
 ['a.b.kawasaki.jp','a.b.kawasaki.jp','a'],
 ['PAYPA1.COM.','paypa1.com','paypa1'],
 ['login.paypa1.example','paypa1.example','paypa1']
];
for(const [host,domain,label] of boundaries)test('Registered boundary: '+host,()=>{
 const result=domainBoundary(host);
 assert.equal(result.registeredDomain,domain);assert.equal(result.domainLabel,label);
 assert.equal(result.suffixListVersion,PUBLIC_SUFFIX_VERSION);
});
test('Unknown suffix uses an explicitly unlisted default rule',()=>{
 assert.equal(domainBoundary('login.paypa1.example').listedSuffix,false);
 assert.equal(domainBoundary('login.paypa1.co.uk').listedSuffix,true);
 for(const host of [null,'com','co.uk','github.io','a..com','bad_name.com','-bad.com','a'.repeat(64)+'.com'])assert.equal(domainBoundary(host),null);
});
for(const host of ['paypa1.com','login.paypa1.com','login.paypa1.co.uk','login.paypa1.github.io','login.paypa1.example'])
 test('Subdomain cannot hide typo: '+host,()=>{
  const result=scoreUrlLocally('https://'+host);
  assert.equal(result.severity,'High');assert(result.reasonCodes.includes('brand_similarity'));
 });
for(const host of ['www.paypal.com','accounts.google.com','login.microsoft.com','example.co.uk','maple.example','ordinary.example'])
 test('No local indicator for control: '+host,()=>{
  assert.equal(scoreUrlLocally('https://'+host).severity,'Low');
 });
test('Brand text before the actual domain remains an explained warning',()=>{
 const result=scoreUrlLocally('https://paypal.com.training.invalid');
 assert.equal(result.severity,'High');assert(result.reasonCodes.includes('embedded_brand'));
 assert.equal(result.domainBoundary.registeredDomain,'training.invalid');
});
test('Contextual indicators alone never become a Critical threat verdict',()=>{
 for(const url of ['https://ordinary.zip','https://xn--bcher-kva.example','https://xn--bcher-kva.zip','https://bit.ly'])
  assert.equal(scoreUrlLocally(url).severity,'Medium');
 const combined=scoreUrlLocally('https://xn--bcher-kva.zip');
 assert.deepEqual(combined.reasonCodes,['internationalized_domain','listed_suffix']);
 assert.equal(scoreUrlLocally('https://paypa1.zip').severity,'High');
});
test('IP literals remain local warnings, not registration-age evidence',()=>{
 for(const url of ['http://192.0.2.1','http://[2001:db8::1]']){
  const result=scoreUrlLocally(url);assert.equal(result.severity,'High');
  assert(result.reasonCodes.includes('ip_literal'));assert.equal(result.domainBoundary,undefined);
 }
});
test('Invalid and unsupported inputs remain Unknown',()=>{
 for(const url of [null,{},'bad','javascript:alert(1)','file:///private','https://user:pass@example.com','https://bad_name.com','https://co.uk','x'.repeat(4097)])
  assert.equal(scoreUrlLocally(url).severity,'Unknown');
});
test('Rules stay offline and do not retain paths or private URL components',()=>{
 const original=globalThis.fetch;globalThis.fetch=()=>{throw new Error('Unexpected network');};
 try{
  const result=scoreUrlLocally('https://login.paypa1.co.uk/private?secret=value#fragment');
  assert.equal(result.policyVersion,LOCAL_RULE_POLICY);
  assert.equal(result.reasons.length,result.reasonCodes.length);
  assert(!/private|secret|value|fragment/.test(JSON.stringify(result)));
 }finally{globalThis.fetch=original;}
});
