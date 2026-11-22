// Offline Public Suffix List matching, including private rules and exceptions.
import {PUBLIC_SUFFIX_RULES, PUBLIC_SUFFIX_VERSION} from './vendor/public-suffix-data.js';
export {PUBLIC_SUFFIX_VERSION};
const exact=new Set(), wildcards=new Set(), exceptions=new Set();
for(const line of PUBLIC_SUFFIX_RULES.split('\n')) {
  const rule=line.trim();
  if(!rule||rule.startsWith('//'))continue;
  const exception=rule.startsWith('!'), wildcard=rule.startsWith('*.');
  const value=rule.slice(exception?1:wildcard?2:0);
  const ascii=new URL('https://'+value).hostname.toLowerCase();
  (exception?exceptions:wildcard?wildcards:exact).add(ascii);
}
export function domainBoundary(input) {
  if(typeof input!=='string')return null;
  const host=input.toLowerCase().replace(/\.$/,'');
  if(host.length>253||!host.includes('.')||host.split('.').some(label=>
    !label||label.length>63||!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)))return null;
  const labels=host.split('.');
  let count=1, known=false;
  for(let i=0;i<labels.length;i++) {
    const candidate=labels.slice(i).join('.');
    if(exceptions.has(candidate)){count=labels.length-i-1;known=true;break;}
    if(exact.has(candidate)&&labels.length-i>=count){count=labels.length-i;known=true;}
    if(i>0&&wildcards.has(candidate)&&labels.length-i+1>=count){count=labels.length-i+1;known=true;}
  }
  if(labels.length<=count)return null;
  return {hostname:host,registeredDomain:labels.slice(-(count+1)).join('.'),
    domainLabel:labels[labels.length-count-1],publicSuffix:labels.slice(-count).join('.'),
    listedSuffix:known,suffixListVersion:PUBLIC_SUFFIX_VERSION};
}
