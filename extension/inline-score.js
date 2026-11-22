// Explainable local heuristics. These do not establish malicious ownership.
import {domainBoundary} from './domain-boundary.js';
export const LOCAL_RULE_POLICY='securescope-local-2026-11-22.1';
const PROTECTED_BRANDS=['google','paypal','microsoft','apple','amazon',
  'facebook','instagram','netflix','chase','bankofamerica'];
const WARNING_TLDS=new Set(['zip','mov','tk','ml','ga','cf','gq','top','xyz','work','click','link']);
const SHORTENERS=new Set(['bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','is.gd','buff.ly']);
const unknown=reason=>({severity:'Unknown',reasons:[reason],reasonCodes:['unassessable_url'],policyVersion:LOCAL_RULE_POLICY});
export function scoreUrlLocally(rawUrl) {
  if(typeof rawUrl!=='string'||rawUrl.length>4096)return unknown('Could not parse URL');
  let url;
  try {url=new URL(rawUrl);}catch{return unknown('Could not parse URL');}
  if(!['http:','https:'].includes(url.protocol)||url.username||url.password)return unknown('Public HTTP(S) address without credentials required');
  const host=url.hostname.toLowerCase().replace(/\.$/,'');
  const signals=[];
  const add=(code,strength,reason)=>signals.push({code,strength,reason});
  const ip=/^\d+\.\d+\.\d+\.\d+$/.test(host)||host.startsWith('[');
  const boundary=ip?null:domainBoundary(host);
  if(!ip&&!boundary)return unknown('Registered domain boundary unavailable');
  if(ip)add('ip_literal','strong','Destination is a raw IP address, not a domain name; this alone does not prove a threat');
  if(host.split('.').some(label=>label.startsWith('xn--')))
    add('internationalized_domain','context','Internationalized domain (punycode); many are legitimate, verify the destination');
  const tld=host.split('.').at(-1);
  if(WARNING_TLDS.has(tld))add('listed_suffix','context',`Uses a TLD (.${tld}) included in the local warning rules; this alone does not prove a threat`);
  if(SHORTENERS.has(host))add('url_shortener','context','Shortened link; final destination is not assessed locally');
  if(boundary) {
    const labels=host.split('.');
    const embedded=PROTECTED_BRANDS.find(brand=>labels.some((label,index)=>
      label===brand&&labels[index+1]==='com'&&index+2<labels.length));
    if(embedded)add('embedded_brand','strong',`Hostname embeds "${embedded}.com" before another domain (possible impersonation)`);
    const label=boundary.domainLabel;
    // Very short brands need tighter limits to reduce innocent-name matches.
    const similar=PROTECTED_BRANDS.find(brand=>{
      const limit=brand.length<=5?1:2;
      return label!==brand&&Math.abs(label.length-brand.length)<=limit&&levenshtein(label,brand)<=limit;
    });
    if(similar)add('brand_similarity','strong',`Registered-domain label closely resembles "${similar}" (possible typosquat)`);
  }
  // Several contextual clues never escalate to High/Critical. Local checks
  // do not produce Critical; backend evidence uses its separate scoring policy.
  const severity=signals.some(s=>s.strength==='strong')?'High':signals.length?'Medium':'Low';
  return {severity,reasons:signals.map(s=>s.reason),reasonCodes:signals.map(s=>s.code),
    policyVersion:LOCAL_RULE_POLICY,...(boundary?{domainBoundary:boundary}:{})};
}
function levenshtein(a,b) {
  let previous=Array.from({length:b.length+1},(_,i)=>i);
  for(let i=1;i<=a.length;i++) {
    const current=[i];
    for(let j=1;j<=b.length;j++)current[j]=Math.min(current[j-1]+1,previous[j]+1,previous[j-1]+(a[i-1]===b[j-1]?0:1));
    previous=current;
  }
  return previous[b.length];
}
