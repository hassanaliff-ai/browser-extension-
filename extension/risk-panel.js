import {escapeHtml as esc} from './core.js';

const LEVELS=new Set(['Low','Medium','High','Critical']);

// Present recorded server evidence. Do not calculate policy weights in Chrome.
export function riskPanel(result={}) {
 const score=result.score;
 const valid=Number.isInteger(score)&&score>=0&&score<=100&&LEVELS.has(result.severity);
 const level=valid?result.severity:'Unknown';
 const incomplete=result.completeness!=='complete';
 const unknown=Array.isArray(result.unknown_codes)?result.unknown_codes:[];
 const findings=Array.isArray(result.findings)?result.findings:[];
 const marker=valid?`<path d="M ${score} 0 v 14" stroke="currentColor" stroke-width="1.2"/>`:'';
 const graphic=valid?`<svg class="policy-scale" viewBox="-1 0 102 14" preserveAspectRatio="none" role="img" aria-label="Backend policy score ${score} out of 100"><rect x="0" y="3" width="30" height="8" fill="#427b63"/><rect x="30" y="3" width="30" height="8" fill="#a56a08"/><rect x="60" y="3" width="20" height="8" fill="#b54725"/><rect x="80" y="3" width="20" height="8" fill="#a62d4b"/>${marker}</svg>`:'';
 const rows=findings.map(f=>{
  const validPoints=Number.isInteger(f.points)&&f.points>=0&&f.points<=100;
  const points=validPoints?`${f.points} points`:'Points not provided';
  const bar=validPoints?`<svg class="policy-finding-bar" viewBox="0 0 100 8" preserveAspectRatio="none" role="img" aria-label="Finding contribution: ${f.points} points out of 100"><rect class="policy-finding-track" width="100" height="8"/><rect class="policy-finding-value" width="${f.points}" height="8"/></svg>`:'';
  return `<li><span>${esc(f.title||f.code||'Recorded finding')}</span><strong>${points}</strong>${bar}</li>`;
 }).join('');
 return `<section class="policy-risk policy-${level.toLowerCase()}" aria-label="Backend risk assessment">
 <div class="policy-heading"><h3>Backend policy risk</h3><strong>${esc(level)}</strong></div>
 <p class="policy-score">${valid?`${score}<span> / 100</span>`:'Unknown'}</p>
 ${graphic}
 <p class="policy-bands">Low 0–29 · Medium 30–59 · High 60–79 · Critical 80–100</p>
 <p>${result.target_kind==='url'?'Risk score based on reputation and domain-age evidence.':'Risk score based on recorded security evidence.'}</p>
 <p class="policy-coverage"><strong>Evidence status:</strong> ${valid?(incomplete?'Incomplete — some checks are unavailable or coverage is not provided.':'Complete for the recorded checks.'):'A valid backend score is unavailable. Unknown does not mean safe.'}</p>
 ${unknown.length?`<p>Unavailable checks: ${unknown.map(esc).join(', ')}</p>`:''}
 ${rows?`<h4>Recorded score contributions</h4><ul class="policy-contributions">${rows}</ul><p class="policy-bands">Contributions are supplied by the backend. Policy caps and applicability can affect the total.</p>`:'<p>No scored findings were supplied in this result.</p>'}
 <p class="policy-bands">Low does not guarantee safety. Missing evidence is not converted into a zero score.</p>
 </section>`;
}
