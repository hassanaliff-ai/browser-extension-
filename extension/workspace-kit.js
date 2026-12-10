import {escapeHtml as esc,API_ORIGIN} from './core.js';

export function validateReportPeriod(kind,value,now=new Date()) {
  const month=/^20\d{2}-(0[1-9]|1[0-2])$/;
  if(kind==='monthly'){
    if(!month.test(value)||value>=now.toISOString().slice(0,7))throw new Error('Select a completed month in UTC.');
    return value;
  }
  if(kind!=='weekly'||!/^20\d{2}-(0[1-9]|1[0-2])-\d{2}$/.test(value))throw new Error('Choose a completed week beginning on Monday in UTC.');
  const start=new Date(value+'T00:00:00Z');
  if(!Number.isFinite(start.getTime())||start.toISOString().slice(0,10)!==value||start.getUTCDay()!==1||start.getTime()+7*86400000>now.getTime())throw new Error('Choose a completed week beginning on Monday in UTC.');
  return value;
}

export function requestedRole(profile,request) {
  return (profile?.approvable_roles??[]).includes(request?.role)?request.role:'';
}

export function updateAccountReview(form,profile,requests) {
  if(form?.dataset.form!=='account-review')return;
  const username=form.querySelector('[name="username"]')?.value;
  const role=form.querySelector('[name="role"]');
  if(role){const value=requestedRole(profile,requests.find(row=>row.username===username));if(value)role.value=value;}
  // A review of one person cannot carry an identity confirmation to another.
  const confirmed=form.querySelector('[name="confirmed"]');if(confirmed)confirmed.checked=false;
  const reason=form.querySelector('[name="reason"]');if(reason)reason.value='';
}

export function resetDestinationReview(form) {
  if(form?.dataset.form!=='access-review')return;
  const confirmed=form.querySelector('[name="confirmed"]');if(confirmed)confirmed.checked=false;
  const reason=form.querySelector('[name="reason"]');if(reason)reason.value='';
}

export function filterRecords(container,query) {
  const rows=Array.from(container?.querySelectorAll('tbody tr')??[]);
  const key=String(query).trim().toLocaleLowerCase();
  let visible=0;
  for(const row of rows){row.hidden=!row.textContent.toLocaleLowerCase().includes(key);if(!row.hidden)visible++;}
  return {visible,total:rows.length};
}

export function connectionBadge(status='unchecked') {
  const label={ready:'API connected',update_required:'API update required',offline:'API unavailable',checking:'Checking API…',unchecked:'Check API connection'}[status]??'Check API connection';
  return `<button type="button" class="connection-chip ${esc(status)}" data-action="check-connection" aria-label="Check API connection"><span class="dot" aria-hidden="true"></span><span>${esc(label)}</span></button>`;
}

export function connectionMessage(result={}) {
  const origin=result.api_origin??API_ORIGIN;
  if(result.status==='update_required')return 'The API is reachable but still uses older website approval permissions. Restart the API on the host, then refresh Website Access. Reloading Chrome alone does not update the backend. '+origin;
  if(result.status==='ready')return 'The configured API is reachable: '+origin;
  const reason={timeout:'The connection timed out.',network_error:'Chrome could not connect to this address.',http_error:'The server returned HTTP '+(result.http_status??'error')+'.',invalid_response:'The server did not return a valid health response.',unexpected_service:'This address did not identify itself as ExtSecure TestAPI.'}[result.reason]??'The API could not be verified.';
  const local=/^http:\/\/(127\.0\.0\.1|localhost)(?::\d+)?$/.test(origin);
  const hosted=/^https:\/\/[a-z0-9-]+\.onrender\.com$/.test(origin);
  if(hosted)return reason+' '+origin+' The free cloud API may need about a minute to wake after inactivity. Retry Check API connection; the host laptop can stay off. A connection timeout does not change account validity.';
  return reason+' '+origin+' '+(local?'This package uses localhost. On another device, install the public HTTPS ZIP; on the host, start TestAPI.':'Open this address with /health in Chrome and check the internet connection. The host computer, API and HTTPS tunnel must be running. Retry Check API connection after connectivity returns; a timeout does not mean your account expired.');
}

export function connectionPanel(status='unchecked',result={}) {
  const origin=result.api_origin??API_ORIGIN,local=/^http:\/\//.test(origin),hosted=/^https:\/\/[a-z0-9-]+\.onrender\.com$/.test(origin);
  return `<section class="panel stack"><div class="row between"><h2>Connection and recovery</h2><div data-connection-badge>${connectionBadge(status)}</div></div><p class="meta">Configured API address</p><p class="code" data-no-translate>${esc(origin)}</p><div data-connection-detail role="status">${status==='unchecked'?'':esc(connectionMessage({...result,status}))}</div><ol class="recovery-steps"><li>${local?'On another device, install the public HTTPS ZIP. Localhost connects only to the device running Chrome.':hosted?'The API and PostgreSQL database are cloud hosted. This laptop can stay off. After inactivity, allow about a minute for the free API to wake, then retry Check API connection.':'Open the configured address with /health in Chrome. The host computer, API and HTTPS tunnel must be running.'}</li><li>Reload ExtSecure on chrome://extensions after replacing its files, then reopen its console.</li><li>Sign in with your approved account and authenticator. Add this Chrome device if requested.</li></ol><p class="meta">A connected API does not guarantee provider availability or a safe result.</p></section>`;
}

export function safeActiveTab(tab) {
  try{const url=new URL(tab?.url);if(!['https:','http:'].includes(url.protocol)||url.username||url.password)return {url:'',host:''};return {url:url.href,host:url.hostname};}
  catch{return {url:'',host:''};}
}

export function accountAccessBody(data) {
 if(data.confirmed!==true&&data.confirmed!=='on')throw new Error('Confirm the account access change before applying it.');
 const reason=String(data.reason??'').trim();
 if(reason.length<8||reason.length>500)throw new Error('Give an account access reason of 8–500 characters.');
 if(data.operation==='disable')return {confirmed:true,reason};
 if(data.operation!=='role'||!['normal_user','manager','administrator'].includes(data.role))throw new Error('Choose a valid account access action and role.');
 return {role:data.role,reason};
}
export function resetAccountAccessReview(form) {
 if(form?.dataset.form!=='account-role')return;
 const confirmed=form.querySelector('[name="confirmed"]');if(confirmed)confirmed.checked=false;
 const reason=form.querySelector('[name="reason"]');if(reason)reason.value='';
}
