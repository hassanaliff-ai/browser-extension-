import {escapeHtml as esc} from './core.js';

export function reportFilename(record,extension='html'){
 const part=value=>String(value??'report').replace(/[^a-zA-Z0-9_-]/g,'-').slice(0,80);
 return `extsecure-${part(record.kind??'monthly')}-${part(record.period)}-${part(record.language??'en')}.${extension}`;
}
export function reportDocument(record){
 const summary=record.narrative?.summary??record.body??'';
 const recommendations=record.narrative?.recommendations??[];
 const source=record.narrative?.source==='verified_statistics'?'Verified statistics · No LLM used':'Saved report · Review against source evidence';
 const stats=record.stats??{};
 const detail=JSON.stringify(record,null,2);
 return `<!doctype html><html lang="${record.language==='ar'?'ar':'en'}" dir="${record.language==='ar'?'rtl':'ltr'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>ExtSecure security report</title><style>body{font:16px/1.6 system-ui,sans-serif;color:#172d36;max-width:960px;margin:40px auto;padding:0 24px}h1,h2{color:#176a71}header{border-bottom:3px solid #176a71}p,li,dd{white-space:pre-wrap;overflow-wrap:anywhere}dl{display:grid;grid-template-columns:1fr 1fr;gap:8px}dt{font-weight:bold}dd{margin:0}pre{white-space:pre-wrap;overflow-wrap:anywhere;border:1px solid #ccd9dc;padding:18px;font-size:12px}@media print{body{margin:0;max-width:none}h2{break-after:avoid}pre{font-size:9px}}</style></head><body><header><h1>ExtSecure security report</h1><p>${esc(record.kind??'monthly')} · ${esc(record.period)} · ${esc(record.language??'en')}</p></header><p>${esc(source)}</p><p>Generated: ${esc(record.generated_at??record.created_at??'Not recorded')} · Period boundaries: UTC</p><h2>Summary</h2><p>${esc(summary)}</p><h2>Recorded statistics</h2><dl>${Object.entries(stats).filter(([,v])=>typeof v==='number'||typeof v==='string').map(([k,v])=>`<dt>${esc(k.replaceAll('_',' '))}</dt><dd>${esc(v)}</dd>`).join('')}</dl>${recommendations.length?`<h2>Recommendations</h2><ul>${recommendations.map(r=>`<li>${esc(r)}</li>`).join('')}</ul>`:''}<p>No recorded activity does not prove safety. This document is a saved snapshot; review its evidence before acting or sharing.</p><h2>Complete saved evidence</h2><pre>${esc(detail)}</pre></body></html>`;
}
export function downloadReportDocument(record){
 const blob=new Blob([reportDocument(record)],{type:'text/html;charset=utf-8'}),url=URL.createObjectURL(blob),anchor=document.createElement('a');
 anchor.href=url;anchor.download=reportFilename(record);anchor.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
