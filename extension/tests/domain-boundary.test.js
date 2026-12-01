import test from 'node:test';
import assert from 'node:assert/strict';
import {domainBoundary,PUBLIC_SUFFIX_VERSION} from '../domain-boundary.js';
import {scoreUrlLocally,LOCAL_RULE_POLICY} from '../inline-score.js';

test('Multi-label public suffixes identify the registrable domain instead of the first label',()=>{
 const result=domainBoundary('login.example.co.uk');
 assert.equal(result.registeredDomain,'example.co.uk');assert.equal(result.domainLabel,'example');assert.equal(result.publicSuffix,'co.uk');
 assert.equal(result.suffixListVersion,PUBLIC_SUFFIX_VERSION);
});
test('Private suffix rules keep independently controlled hosting tenants separate',()=>{
 assert.equal(domainBoundary('login.tenant.github.io').registeredDomain,'tenant.github.io');
 assert.equal(domainBoundary('tenant.blogspot.com').registeredDomain,'tenant.blogspot.com');
});
test('Wildcard and exception suffix rules are both respected',()=>{
 assert.equal(domainBoundary('a.b.ck').publicSuffix,'b.ck');
 assert.equal(domainBoundary('a.b.ck').registeredDomain,'a.b.ck');
 assert.equal(domainBoundary('www.ck').publicSuffix,'ck');
 assert.equal(domainBoundary('www.city.kawasaki.jp').registeredDomain,'city.kawasaki.jp');
});
test('Invalid names and suffix-only names do not acquire an invented boundary',()=>{
 for(const value of [null,'localhost','co.uk','bad..com','-bad.com','a'.repeat(64)+'.com'])assert.equal(domainBoundary(value),null);
});
test('Boundary matching canonicalizes case and an absolute DNS trailing dot',()=>{
 assert.equal(domainBoundary('WWW.Example.COM.').registeredDomain,'example.com');
});
test('Brand checks use the registered label beneath multi-label suffixes',()=>{
 assert.equal(scoreUrlLocally('https://login.paypal.co.uk/').severity,'Low');
 const suspected=scoreUrlLocally('https://login.paypa1.co.uk/');
 assert.equal(suspected.severity,'High');assert(suspected.reasonCodes.includes('brand_similarity'));
 assert.equal(suspected.policyVersion,LOCAL_RULE_POLICY);
});
test('Multiple contextual clues never manufacture a Critical local verdict',()=>{
 const result=scoreUrlLocally('https://xn--e1afmkfd.xyz/');
 assert.equal(result.severity,'Medium');assert(result.reasonCodes.includes('internationalized_domain'));assert(result.reasonCodes.includes('listed_suffix'));
 assert.equal(scoreUrlLocally('https://paypal.com.evil.xyz/').severity,'High');
});
test('Local checks do not perform network lookups or treat unsupported URLs as safe',()=>{
 const original=globalThis.fetch;globalThis.fetch=()=>{throw new Error('Network forbidden');};
 try{
  for(const url of ['file:///private','javascript:alert(1)','https://user:password@example.com','bad'])assert.equal(scoreUrlLocally(url).severity,'Unknown');
  assert.equal(scoreUrlLocally('https://www.example.com/').severity,'Low');
 }finally{globalThis.fetch=original;}
});
