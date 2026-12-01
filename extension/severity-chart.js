import {escapeHtml as esc} from './core.js';

export const CHART_SEVERITIES=Object.freeze(['Low','Medium','High','Critical','Unknown']);
const COLORS=['#427b63','#a56a08','#b54725','#a62d4b','#738498'];

export function countSeverities(rows=[]) {
 const counts=Object.fromEntries(CHART_SEVERITIES.map(level=>[level,0]));
 for(const row of rows)counts[CHART_SEVERITIES.includes(row?.severity)?row.severity:'Unknown']++;
 return counts;
}

// Input is only the records already returned by the authorised API endpoint.
export function filterScanRecords(rows=[],filters={},now=Date.now()) {
 const days=['7','30'].includes(String(filters.days))?Number(filters.days):null;
 const query=String(filters.query??'').trim().toLocaleLowerCase();
 return rows.filter(row=>{
  if(filters.kind&&filters.kind!=='all'){
   const matches=filters.kind==='download'?['download','hash'].includes(row.target_kind):row.target_kind===filters.kind;
   if(!matches)return false;
  }
  const severity=CHART_SEVERITIES.includes(row.severity)?row.severity:'Unknown';
  if(filters.severity&&filters.severity!=='all'&&severity!==filters.severity)return false;
  if(days!==null){const at=Date.parse(row.created_at);if(!Number.isFinite(at)||at<now-days*86400000||at>now)return false;}
  return !query||[row.target_display,severity,row.score,row.completeness,row.created_at].some(value=>String(value??'').toLocaleLowerCase().includes(query));
 });
}

export function severityChart(counts,{scope='Authorised scan records',heading='Severity distribution'}={}) {
 if(!counts||typeof counts!=='object'||CHART_SEVERITIES.some(level=>counts[level]!==undefined&&(!Number.isSafeInteger(counts[level])||counts[level]<0))){
  return `<section class="severity-chart" aria-label="Severity distribution"><h3>${esc(heading)}</h3><p>Severity counts are unavailable. Missing data is not a zero count.</p></section>`;
 }
 const values=CHART_SEVERITIES.map(level=>counts[level]??0);
 const total=values.reduce((sum,n)=>sum+n,0);
 if(!Number.isSafeInteger(total))return severityChart(null,{scope,heading});
 return `<section class="severity-chart" aria-label="Severity distribution">
 <div class="severity-chart-heading"><h3>${esc(heading)}</h3><strong>${total} recorded ${total===1?'scan':'scans'}</strong></div>
 <p class="severity-chart-scope">${esc(scope)}</p>
 ${total?'':'<p class="severity-chart-empty">No recorded scans match this view.</p>'}
 <ul class="severity-chart-rows">${CHART_SEVERITIES.map((level,i)=>{
  const n=values[i],pct=total?100*n/total:0;
  return `<li><div class="severity-chart-label"><strong>${level}</strong><span>${n} ${n===1?'scan':'scans'} · ${pct.toFixed(1)}%</span></div><svg class="severity-chart-bar" viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label="${level}: ${n} of ${total} recorded scans"><rect class="severity-chart-track" width="100" height="10" rx="1"/><rect width="${pct}" height="10" rx="1" fill="${COLORS[i]}"/></svg></li>`;
 }).join('')}</ul>
 <p class="severity-chart-note">Bars show each category's share of the recorded scans in this view. These are scan counts, not unique websites or probabilities of attack. Unknown means no severity assessment was available; Low does not guarantee safety.</p>
 </section>`;
}
