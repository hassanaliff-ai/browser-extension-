import {createLiveUpdates} from './live-updates.js';
import {QUIET_PATHS,sameAccess,refreshStamp,readQuietSnapshot,patchQuietContent} from './quiet-refresh.js';
import {severityChart,countSeverities,filterScanRecords} from './severity-chart.js';
import {riskPanel} from './risk-panel.js';
import {providerPanel,providerSummary,incidentRulesPanel} from './provider-panel.js';
import {domainAgeText} from './domain-age.js';
import {installFormValidation,clearFormValidation} from './form-validation.js';
import {actionDisclosure,actionTone,deviceAccessChoices,handleActionPanelClick,dismissActionPanel,setActionPanelBusy} from './action-panels.js';
import {inspectFilename} from './file-name-safety.js';
import {decodeQrImage} from './qr-safety.js';
import {requestInventoryPermission} from './inventory.js';
import {databasePanel} from './database-panel.js';
import {incidentSafetyPanel,incidentActionBody} from './incident-safety.js';
import {scanEvidenceExport} from './evidence-export.js';
import {loadTableSize,saveTableSize,observeTableSize} from './table-settings.js';
import {avatar,prepareLogo} from './account-logo.js';

import {explanationForm,runExplanation,intelligenceReports,runPeriodReport,downloadPeriodReport,changePeriodInput} from './intelligence-ui.js';

import {connectionBadge,connectionPanel,connectionMessage,filterRecords,requestedRole,updateAccountReview,resetDestinationReview,accountAccessBody,resetAccountAccessReview} from './workspace-kit.js';

import {updateAccessDecision} from './review-controls.js';
import {accountValidityFields,accountValidityBody,accountValidityChangeBody,accountValidityText,updateAccountValidity,resetAccountValidity} from './account-validity.js';

import {lookupFeedback} from './scan-feedback.js';
import {feedbackSubmission,feedbackCreateBody,feedbackReviewBody,FEEDBACK_OUTCOMES} from './user-feedback.js';
import {suggestionsPanel,suggestionCreateBody,suggestionReviewBody} from './user-suggestions.js';
import {LOGIN_HELP,registrationPendingPanel} from './registration-flow.js';

import {consoleNavigation,filterConsoleNavigation,toggleConsoleNavigation} from './console-navigation.js';

import {installLiveClock} from './live-clock.js';
import {THEMES,resolvedTheme} from './theme.js';
import {animateSection,animateDashboard} from './motion.js';
import {passwordRecoveryForm,passwordChangeForm,passwordFields} from './password-ui.js';
import {downloadReportDocument} from './report-download.js';

import {escapeHtml as esc,SEVERITIES,roleCanWrite,completedMonth,reportPeriod,hashFile,validDigest,privateTarget,VERSION,reviewableAccessRequests,accessReviewBody} from './core.js';

import {send,isExtension,previewNotice,inventoryCompatibility,workerUpdateError,restartExtension} from './transport.js';

import {TABLE_SIZES,LANGUAGES,TIME_ZONES,setPreferences,getPreferences,formatDate,formatNumber,translate,observeLocalization,localize} from './locale.js';



const popup=document.body.classList.contains('popup');

const app=document.querySelector('#app');

let state={},view='',authMode='login',qr='',manualSecret='',pageData={},selected='',period=completedMonth(),scanResult=null,requestSequence=0,busy=false,loading=false,queuedView='';

let extensionDevice='',extensionRemoved=false,renderedView='';
let liveLabel='Periodic updates',liveRefreshing=false,quietRetry=false,quietReadCache=null,lastQuietFingerprint='';
const liveViews=new Set(['overview','alerts','findings','history','myhistory','accounts','access']);
function quietReady(){return !document.hidden&&!popup&&!busy&&!loading&&!!state.profile&&!document.querySelector('dialog[open]')&&![...app.querySelectorAll('form[data-dirty="true"]')].some(f=>f.getClientRects().length>0)&&!document.activeElement?.closest('form')&&document.getSelection?.()?.isCollapsed!==false;}
function safeToRefresh(){return !liveRefreshing&&quietReady();}
function liveCanRefresh(){return liveViews.has(view)&&safeToRefresh();}
const liveUpdates=createLiveUpdates({
 ticket:()=>send({type:'LIVE_TICKET'}),canRefresh:liveCanRefresh,
 onDenied:()=>{void (async()=>{try{state=await send({type:'STATE'});if(!state.profile){liveUpdates.stop();await renderAuth();}}catch(error){if([401,403].includes(error.status)){state={};liveUpdates.stop();await renderAuth();}}})();},
 onStatus:label=>{if(liveLabel===label)return;liveLabel=label;for(const node of app.querySelectorAll('[data-live-updates]'))if(node.textContent!==label)node.textContent=label;},
 onChange:()=>void refreshLiveData()
});
function currentRefreshStamp(){return refreshStamp(view,requestSequence,selected,extensionDevice,state.profile?.username);}
async function refreshLiveData(){
 if(!safeToRefresh()||!QUIET_PATHS[view])return;
 liveRefreshing=true;
 const stamp=currentRefreshStamp(),targetView=view;
 try{
  const snapshot=await readQuietSnapshot(targetView,{
   readState:()=>send({type:'STATE'}),read:path=>send({type:'API',path:'/api/'+path}),
   readHealth:()=>send({type:'HEALTH'}).catch(()=>({status:'offline'}))
  });
  if(stamp!==currentRefreshStamp())return;
  if(!snapshot.state.profile){liveUpdates.stop();state={};await renderAuth();return;}
  if(!sameAccess(state.profile,snapshot.state.profile)){state=snapshot.state;await renderView();return;}
  if(!quietReady()){quietRetry=true;liveUpdates.defer();return;}
  if(snapshot.fingerprint===lastQuietFingerprint){quietRetry=false;return;}
  const saved={state,pageData,selected,extensionDevice};let html,next;
  // Only resolved, pre-fetched reads are available while rendering. No browser
  // event can interleave a network wait with these temporary renderer globals.
  try{
   quietReadCache=snapshot;state=snapshot.state;
   html=await renderers[targetView]();next={pageData,selected,extensionDevice};
  }finally{state=saved.state;pageData=saved.pageData;selected=saved.selected;extensionDevice=saved.extensionDevice;quietReadCache=null;}
  if(stamp!==currentRefreshStamp())return;
  if(!quietReady()){quietRetry=true;liveUpdates.defer();return;}
  if((selected&&next.selected!==selected)||(extensionDevice&&next.extensionDevice!==extensionDevice)){quietRetry=true;return;}
  const result=patchQuietContent(app.querySelector('#content'),html,{prepare:fragment=>{
   if(['history','myhistory'].includes(targetView))updateScanCharts(fragment,next.pageData,app);
   else if(targetView==='findings'){
    const query=app.querySelector('#filter')?.value??'',records=fragment.querySelector('#records-table');
    if(query&&records){const result=filterRecords(records,query),count=fragment.querySelector('#filter-count'),empty=fragment.querySelector('#filter-empty');if(count)count.textContent=number(result.visible)+' / '+number(result.total)+' '+translate('matching records');if(empty)empty.hidden=result.visible>0;}
   }
   localize(fragment);
  }});
  if(!result.applied){quietRetry=true;return;}
  state=snapshot.state;pageData=next.pageData;selected=next.selected;extensionDevice=next.extensionDevice;
  lastQuietFingerprint=snapshot.fingerprint;quietRetry=false;
 }catch(error){quietRetry=true;if(error.status===401){liveUpdates.stop();await handleExpiredSession(error);}}
 finally{liveRefreshing=false;liveUpdates.flush();}
}
window.addEventListener('pagehide',()=>liveUpdates.stop());
document.addEventListener('visibilitychange',()=>{if(document.hidden)liveUpdates.stop();else if(state.profile&&!popup){liveUpdates.start();liveUpdates.flush();}});
app.addEventListener('focusout',()=>setTimeout(()=>liveUpdates.flush(),0));

let qrLink=null,filenameSignal=null;
let feedbackOffset=0,feedbackStatus='';
let suggestionOffset=0,suggestionStatus='';
let devicePairing=null,deviceFilter='all',connectionStatus='unchecked',toastTimer,monthlyOpen=false;
let connectionResult={};
let authUsername='';

async function checkConnection(silent=false){

 connectionStatus='checking';paintConnection();

 try{connectionResult=await send({type:'HEALTH'});connectionStatus=connectionResult.status;}catch{connectionResult={status:'offline',reason:'network_error'};connectionStatus='offline';}

 paintConnection();for(const element of app.querySelectorAll?.('[data-connection-detail]')??[])element.textContent=connectionMessage(connectionResult);if(!silent)toast(connectionMessage(connectionResult),connectionStatus!=='ready');

}

function paintConnection(){for(const element of app.querySelectorAll?.('[data-connection-badge]')??[])element.innerHTML=connectionBadge(connectionStatus);}

const ICONS={shield:'M12 3l8 3v6c0 5-5 8-8 10-3-2-8-5-8-10V6z M8 12l3 3 5-6',grid:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',alert:'M12 3l10 18H2z M12 9v5 M12 18h.01',search:'M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16 M16 16l6 6',file:'M6 2h8l5 5v15H6z M14 2v6h5 M9 13h7 M9 17h7',clock:'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20 M12 6v6l4 2',device:'M3 4h18v13H3z M8 21h8 M12 17v4',extension:'M4 4h5c-2-5 8-5 6 0h5v5c5-2 5 8 0 6v5h-5c2-5-8-5-6 0H4z',chart:'M3 3v18h18 M7 15l5-6 4 3 5-8',check:'M5 12l4 4 10-10',arrow:'M5 12h14 M14 7l5 5-5 5',users:'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8 M2 21v-3c0-6 14-6 14 0v3 M17 4c5 0 5 7 0 7 M18 15c4 0 4 3 4 6',case:'M3 7h18v14H3z M8 7V3h8v4 M3 12h18 M10 12v3h4v-3',sliders:'M4 3v18 M12 3v18 M20 3v18 M1 8h6 M9 16h6 M17 10h6',lock:'M5 10h14v12H5z M8 10V6c0-6 8-6 8 0v4 M12 15v3',help:'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20 M9 8c0-4 8-4 6 1l-3 3v2 M12 18h.01',logout:'M9 3H3v18h6 M9 12h12 M17 8l4 4-4 4',refresh:'M20 8A9 9 0 1 0 20 16 M20 2v6h-6',download:'M12 3v12 M7 10l5 5 5-5 M3 17v4h18v-4',globe:'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20 M2 12h20 M12 2c-5 6-5 14 0 20 M12 2c5 6 5 14 0 20'};

const icon=name=>`<svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><path d="${ICONS[name]??ICONS.shield}"/></svg>`;

const brand=()=>'<div class="brand"><img src="icons/extsecure-logo.png" alt=""><div>ExtSecure<small>Browser security</small></div></div>';

const tag=value=>`<span class="tag ${esc(String(value??'Unknown').toLowerCase().replace(/[^a-z_]/g,''))}"><span class="dot"></span>${esc(value??'Unknown')}</span>`;

const btn=(text,action='',cls='',attrs='')=>`<button class="btn ${cls}" ${action?`data-action="${esc(action)}"`:''} ${attrs}>${esc(text)}</button>`;

const notice=(text,type='',preserve=false)=>`<div class="notice ${type}"${preserve?' data-no-translate':''}>${esc(text)}</div>`;

const evidence=value=>`<span data-no-translate>${esc(value)}</span>`;

const empty=(title='No records yet',text='Completed checks will appear here with their evidence and next steps.')=>`<div class="empty">${icon('shield')}<h3>${esc(title)}</h3><p>${esc(text)}</p></div>`;

const field=(label,name,type='text',value='',attrs='')=>`<label class="field"><span>${esc(label)}</span><input name="${name}" type="${type}" value="${esc(value)}" ${attrs}></label>`;

const textarea=(label,name,value='',attrs='')=>`<label class="field"><span>${esc(label)}</span><textarea name="${name}" ${attrs}>${esc(value)}</textarea></label>`;

const options=(rows,current)=>rows.map(row=>{const [value,label]=Array.isArray(row)?row:[row,row];return `<option value="${esc(value)}" ${value===current?'selected':''}>${esc(label)}</option>`;}).join('');

const select=(label,name,rows,current='',attrs='')=>`<label class="field"><span>${esc(label)}</span><select name="${name}" ${attrs}>${options(rows,current)}</select></label>`;

const reason=()=>textarea('Decision reason','reason','','required minlength="8" maxlength="2000" placeholder="Record the evidence and why this action is appropriate."');

const check=(text,name,checked=false,required=false)=>`<label class="check ${name==='confirmed'?'check-confirmation':''}"><input type="checkbox" name="${name}" ${checked?'checked':''} ${required?'required aria-required="true"':''}><span>${esc(text)}</span></label>`;

const form=(action,content,submit='Save change',cls='primary')=>`<form class="form" data-form="${action}" data-action-tone="${actionTone(action,content)}">${content}<div class="notice error form-error" role="alert" tabindex="-1" hidden></div><div class="form-actions">${btn(submit,'',actionTone(action,content)==='danger'?'danger '+cls.replace('primary',''):cls,'type="submit"')}</div></form>`;

const details=actionDisclosure;

const number=formatNumber;

const date=formatDate;

const short=value=>String(value??'').length>38?String(value).slice(0,35)+'…':String(value??'—');

const json=value=>esc(JSON.stringify(value,null,2));

const api=(path,method='GET',body)=>{if(quietReadCache){if(method==='GET'&&quietReadCache.reads.has(path))return Promise.resolve(quietReadCache.reads.get(path));throw new Error('Background renderer requested an uncached action');}return send({type:'API',path:'/api/'+path,method,body});};

const can=area=>roleCanWrite(state.profile,area);

const table=(rows,columns,extra='')=>!Array.isArray(rows)||!rows.length?empty('Nothing to review',extra||'No records are available for this selection.'):`<div class="table-block"><div class="table-controls">${select('Table size','tableSize',TABLE_SIZES,getPreferences().tableSize,'data-table-size')}</div><div class="table-wrap"><table><thead><tr>${columns.map(([label])=>`<th scope="col">${label}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>`<tr data-live-key="${esc(r.id??r.username??r.label??r.device_id??'')}">${columns.map(([,key])=>`<td>${typeof key==='function'?key(r):evidence(typeof r[key]==='object'?JSON.stringify(r[key]):r[key]??'—')}</td>`).join('')}</tr>`).join('')}</tbody></table></div></div>`;

const metrics=rows=>`<div class="metrics ${rows.length===3?'three':''}">${rows.map(([label,value,note,i])=>`<div class="metric" data-live-key="metric:${esc(label)}"><div class="metric-top"><span>${esc(label)}</span>${icon(i??'chart')}</div><strong>${number(value)}</strong><small>${esc(note??'Recorded results')}</small></div>`).join('')}</div>`;

const VIEWS=[

 ['overview','Overview','grid','Monitor','A clear view of browser risk and the decisions that need attention.'],

 ['scan','Scan a page','globe','Monitor','Check a web destination without sending query strings or fragments.'],

 ['alerts','Alerts','alert','Monitor','Review high-severity threats and document the response.'],

 ['findings','Findings','search','Monitor','Inspect confirmed signals and the evidence behind each score.'],

 ['risks','Risk levels','chart','Monitor','Understand the active policy and how confirmed signals affect severity.'],

 ['files','Downloaded-file checks','file','Monitor','Calculate SHA-256 in the extension; send only the file hash for lookup.'],

 ['history','Scan history','clock','Monitor','Follow past checks, assessment completeness and recorded decisions.'],

 ['devices','Devices','device','Inventory','Register devices, link Chrome profiles and manage blocked access.'],

 ['extensions','Extensions','extension','Inventory','Choose a device, review its installed extensions and manage their access.'],

 ['events','Security events','clock','Investigate','Trace scans, threats, alert decisions and notification delivery.'],

 ['blocks','Threat blocklist','lock','Investigate','Review automatically blocked threats and their linked investigations.'],
 ['cases','Incident cases','case','Investigate','Assign an investigation, record evidence and track it through resolution.'],
 ['feedback','User feedback','help','Investigate','Report a concern about a scan and follow administrator review.'],

 ['access','Website access','globe','Investigate','Request website access or review approvals before a blocked page can open.'],

 ['overrides','Whitelist & overrides','check','Investigate','Manage controlled exceptions while preserving the original risk evidence.'],

 ['reports','Reports','chart','Investigate','Review weekly and monthly reports, aggregate statistics and machine-learning evidence.'],


 ['privacy','Privacy governance','lock','Govern','Define collection rules, access and retention for security evidence.'],

 ['evaluation','Detection evaluation','search','Govern','Compare scoring against labelled scenarios and examine incorrect outcomes.'],

 ['usability','Usability and accessibility','users','Govern','Record walkthroughs, accessibility issues and verified fixes.'],

 ['accounts','Accounts','users','Govern','Approve registrations and assign each account the minimum appropriate access.'],

 ['guidance','Security guidance','help','Support','Understand findings and choose a sensible next action.'],
 ['suggestions','User suggestions','help','Support','Suggest improvements and follow administrator responses.'],

 ['settings','Settings','sliders','Support','Personalize the extension appearance, language and display times.'],

 ['account','My account','lock','Support','Review your assigned role and current verified session.'],

 ['myhistory','My file history','clock','Support','Review only the checks submitted through your own account.'],

];

function inventoryRecovery(){const i=state.profile?.inventory;return i?.pending||i?.blocked||(i?.enrollment_required&&!i?.linked);}

function allowedViews(){return VIEWS.filter(([key,label])=>inventoryRecovery()?['account','settings',...(can('inventory')?['devices','extensions']:[])].includes(key):key==='settings'?true:key==='scan'?can('scan'):state.profile?.views?.includes(label));}

function devicePairForm(){return isExtension?form('device-pair',field('One-time device pairing code','code','text','','required minlength="20" maxlength="100" autocomplete="off"'),'Link this Chrome profile'):notice('Device pairing requires loading ExtSecure in Chrome.','warning');}

function deviceConnection(){

 const i=state.profile?.inventory??{};

 const compatibility=inventoryCompatibility(state);

 if(isExtension&&!compatibility.ready)return `<section class="panel stack"><h2>Update the Chrome connection</h2>${notice('Chrome is running an older ExtSecure worker. Restart the extension to enable device and extension connection.','warning')}<p class="meta">${esc('Console '+compatibility.ui_version+' · Worker '+compatibility.worker_version)}</p>${btn('Restart ExtSecure','restart-extension','primary')}<p class="muted">After restarting, close this console tab, reopen ExtSecure from the Chrome extension icon and sign in. Device records stay saved.</p><p class="meta">${esc('Load the extension folder: C:\\Users\\hassa\\browser-extension-\\extension')}</p></section>`;

 const message=i.pending?'Device added. Waiting for administrator approval.':i.blocked?'This device is blocked. An administrator must unblock it before scans or website access can continue.':i.linked?'This Chrome profile is connected.':'Add this device to connect Chrome inventory automatically.';

 const optional=details('Optional device details',`<div class="fields">${field('Device name (optional)','name','text','','maxlength="120" placeholder="Automatically named"')}${field('IP address (optional)','ip_address','text','','maxlength="45" placeholder="Enter a LAN IP if needed"')}</div>`);

 const initialAccess=i.linked?'':deviceAccessChoices(can('inventory'))+notice(can('inventory')?'Trusted device allows ExtSecure activity. Blocked device records this device but denies scans and website access until an administrator allows it.':'Trusted device requests administrator approval. Blocked device records this device with access denied until an administrator allows it.');

 const connect=isExtension&&!i.blocked&&!i.pending?details(i.linked?'Refresh devices & extensions':'Add this device',form('device-connect',initialAccess+optional,i.linked?'Refresh devices & extensions':'Add this device')):'';

 if(isExtension&&i.linked&&!i.blocked&&!i.pending&&i.management_permission===true&&i.management_api_available===false)return `<section class="panel stack"><h2>Refresh Chrome inventory access</h2>${notice('Chrome allowed inventory permission, but the inventory API has not loaded in this extension worker. Restart ExtSecure, reopen its console and sign in. Your connected device and saved inventory are retained.','warning')}${btn('Restart ExtSecure','restart-extension','primary')}${btn('Check again','refresh','small')}</section>`;

 if(isExtension&&i.linked&&!i.blocked&&!i.pending)return `<section class="panel stack"><div class="row between"><div><h2>Device & Chrome connection</h2><p class="meta" data-no-translate>${esc(i.device_name??'')}</p></div>${tag(i.management_permission===false?'Permission required':i.last_sync?'Inventory synced':'Inventory not synced')}</div>${i.management_permission!==true?notice('Click Connect Chrome extensions, then allow the Chrome permission prompt to include installed extensions. Your device is already registered.','warning'):!i.last_sync?notice('Chrome inventory access is already allowed. Click Sync Chrome extensions to upload this profile’s installed extensions.','warning'):''}<div>${btn(i.management_permission===true?'Sync Chrome extensions':'Connect Chrome extensions','sync-inventory','primary')}${btn('Apply pending extension controls','apply-extension-controls','small')}</div>${details('Connection details',`<div class="stack">${connect}<p class="meta">Only installed extension IDs, names, versions and control capabilities are synced.</p>${details('Existing device connection (advanced)',devicePairForm())}</div>`)}</section>`;

 return `<section class="panel stack"><h2>Device & Chrome connection</h2>${notice(message,i.blocked?'error':i.pending?'warning':i.linked?'success':'')}${i.linked?`<p class="meta" data-no-translate>${esc(i.device_name)}</p>`:''}${connect}${isExtension&&i.linked&&!i.blocked&&!i.pending?btn('Connect Chrome extensions','sync-inventory','primary')+btn('Apply pending extension controls','apply-extension-controls','small'):''}${i.pending?btn('Check approval status','refresh'):''}${i.blocked&&can('inventory')?btn('Manage device access','go-devices'):''}<p class="muted">Add this device registers this Chrome profile and ExtSecure first. Then click Connect Chrome extensions and allow Chrome's permission prompt to include installed extensions. The operating system is detected automatically.</p><p class="meta">IP is optional. Localhost is not saved as your computer's LAN address. Only installed extension IDs, names, versions and control capabilities are synced.</p>${!isExtension?notice('Load ExtSecure in Chrome to add this device.','warning'):''}${isExtension?details('Existing device connection (advanced)',devicePairForm()):''}</section>`;

}

function inventoryRemovalForm(kind,row,restore=false){
 if(!can('inventory'))return 'Read only';
 if(row.inventory_removed&&!restore)return 'Removed · history retained';
 return details(restore?'Restore to inventory':'Remove',form('inventory-remove',`<input type="hidden" name="kind" value="${kind}"><input type="hidden" name="record_id" value="${esc(row.id)}"><input type="hidden" name="restore" value="${restore?'yes':'no'}"><div class="action-target"><span class="meta">${kind==='devices'?'Selected device':'Selected extension'}</span><strong data-no-translate>${esc(row.name)}</strong></div>${notice(restore?'Restore this record to active inventory. Security history is retained.':kind==='devices'?'Removing this device revokes its Chrome connection and removes its extensions from active inventory. Security history is retained.':'This removes the inventory entry only. It does not uninstall the extension or release existing threat blocks.')}${reason()}${check('I confirm the selected record.','confirmed',false,true)}`,restore?'Restore':'Remove','small'));
}
async function devicesPage(){

 const rows=await api('devices');pageData={rows};const registered=rows.filter(r=>r.registered&&!r.inventory_removed),shown=deviceFilter==='removed'?rows.filter(r=>r.inventory_removed):registered.filter(r=>deviceFilter==='all'||(deviceFilter==='blocked'?r.blocked:deviceFilter==='pending'?r.pending:deviceFilter==='offline'?r.online===false:r.online===true));

 const columns=[['Device','name'],['Requested by','requested_by'],['IP address',r=>r.ip_address?evidence(r.ip_address)+`<div class="meta">${esc(translate(r.ip_source))}</div>`:esc(translate('Not provided'))],['Operating system','operating_system'],['Status',r=>tag(r.status)],['Device access',r=>tag(r.access_status??(r.blocked?'Blocked':r.pending?'Pending approval':'Trusted'))],['Last contact',r=>esc(date(r.last_heartbeat))],['Last sync',r=>esc(date(r.last_sync))],['Actions',r=>inventoryRemovalForm('devices',r,!!r.inventory_removed)]];

 return metrics([['Registered devices',registered.length,'Managed inventory','device'],['Pending approval',registered.filter(r=>r.pending).length,'Administrator review needed','users'],['Blocked devices',registered.filter(r=>r.blocked).length,'Backend access denied','lock']])+deviceConnection()+`<section class="panel stack"><div class="row between"><h2>Device inventory</h2>${select('Show devices','device_filter',[['all','All devices'],['pending','Pending approval'],['active','Active devices'],['offline','Offline devices'],['blocked','Blocked devices'],['removed','Removed devices']],deviceFilter)}</div><p class="meta">Status is based on extension check-ins. Offline means Chrome is closed, disconnected, asleep or the device is off.</p>${table(shown,columns,'Click Add this device on the computer you want to connect.')}</section>${can('inventory')&&registered.length?`<section class="panel stack"><h2>Manage device access</h2>${details('Change device access',form('device-status',select('Device','device_id',registered.map(r=>[r.id,r.name+' · '+(r.access_status??r.status)]))+select('Device access','blocked',[['false','Allow device'],['true','Block device']])+reason(),'Save device access'))}<p class="meta">Allow device approves a pending request or unblocks a device. Block device denies ExtSecure scans and website approvals.</p>${details('Advanced connection recovery',form('device-code',select('Device','device_id',registered.map(r=>[r.id,r.name]))+reason(),'Issue new pairing code','small'))}${devicePairing?`<div class="stack">${field('One-time pairing code','pairing_code','text',devicePairing.pairing_code,'readonly autocomplete="off" data-no-translate')}<p class="meta">${esc(date(devicePairing.expires_at))}</p></div>`:''}</section>`:''}${rows.some(r=>!r.registered&&!r.inventory_removed)?details('Older scan records',table(rows.filter(r=>!r.registered&&!r.inventory_removed),[['Device','name'],['Actions',r=>inventoryRemovalForm('devices',r,!!r.inventory_removed)]])):''}`;

}

function extensionControlError(code){return {chrome_restricted:'Chrome or organization policy prevented this action.',confirmation_cancelled:'Chrome confirmation was cancelled. Try again on the target profile.',not_installed:'The extension is no longer installed. Refresh inventory.',permission_required:'Allow Chrome management permission first.',browser_action_failed:'Chrome could not apply this action. Try Apply pending extension controls on the target profile.'}[code]??'The extension action could not be applied.';}
async function extensionsPage(){
 const devices=await api('devices');
 const available=devices.filter(d=>d.registered&&(!d.inventory_removed||extensionRemoved));
 if(!available.some(d=>d.id===extensionDevice))extensionDevice='';
 if(!extensionDevice){pageData={rows:devices,devices};return `<section class="panel stack inventory-device-picker"><div class="row between"><div><h2>Chrome extension inventory</h2><p class="muted">Click a device name to view its extensions.</p></div>${tag(String(available.length))}</div><label class="check"><input type="checkbox" name="extension_removed" ${extensionRemoved?'checked':''}>Show removed devices</label>${table(available,[['Device',d=>btn(d.name,'open-device-extensions','inventory-device-link',`data-device-id="${esc(d.id)}" aria-label="${esc(d.name)}" data-no-translate`)],['User','requested_by'],['Operating system','operating_system'],['Status',d=>tag(d.status)],['Device access',d=>tag(d.access_status??(d.blocked?'Blocked':'Trusted'))],['Last contact',d=>esc(date(d.last_heartbeat))],['Connection',d=>d.id===state.profile?.inventory?.device_id?'This Chrome profile':d.linked===false?'Awaiting pairing':'Other profile'],['Last sync',d=>d.last_sync?esc(date(d.last_sync)):esc(translate('Full inventory not synced'))],['Actions',d=>inventoryRemovalForm('devices',d,!!d.inventory_removed)]],'No devices are registered. Add this device to connect Chrome inventory.')}<p class="meta">Status is based on extension check-ins. Offline means Chrome is closed, disconnected, asleep or the device is off.</p></section>${details('Device & Chrome connection',deviceConnection())}`;}

 const rows=await api('extensions');pageData={rows,devices};
 const shown=rows.filter(r=>r.device_id===extensionDevice&&(extensionRemoved||(!r.inventory_removed&&r.status!=='Not installed')));
 const current=state.profile?.inventory?.device_id;
 const device=available.find(d=>d.id===extensionDevice);
 const controls=r=>r.inventory_removed?'Removed from inventory':(!can('extension-controls')||r.can_control===false)?'Higher approver required':r.protected?'ExtSecure protected':!r.installed?'Not installed':(!r.may_disable&&!r.may_enable)?'Chrome protected':details('Manage extension',form('extension-control',`<input type="hidden" name="extension_id" value="${esc(r.id)}"><div class="action-target"><span class="meta">Selected extension</span><strong data-no-translate>${esc(r.name)}</strong><span class="meta" data-no-translate>${esc(device.name)} · ${esc(r.version??'')}</span></div>${notice('Chrome controls affect the selected device. Removing from Chrome requests uninstall; removing from inventory only archives its record.')}${select('Action','desired',[...(r.may_enable?[['enabled','Turn on']]:[]),...(r.may_disable?[['disabled','Turn off'],['blocked','Block'],...(state.profile.role==='manager'?[]:[['removed','Remove from Chrome']])]:[])])}${reason()}${check('I confirm the extension and target device.','confirmed',false,true)}`,'Apply','small'));
 return `<section class="panel stack"><div class="row between"><h2>Chrome extension inventory</h2>${btn('Back to devices','back-extension-devices','small')}</div><div class="inventory-device-summary"><h3 data-no-translate>${esc(device.name)}</h3><div class="row">${tag(device.status)}${tag(device.access_status??(device.blocked?'Blocked':'Trusted'))}<span data-no-translate>${esc(device.operating_system??'Unknown OS')}</span></div></div>${!device.last_sync?notice('Full inventory has not been synced from this device. On that device, open My account, click Connect Chrome extensions and allow Chrome inventory permission.','warning'):''}<p class="meta">Only extensions installed in the connected Chrome profile are included. Other Chrome profiles and browsers need their own connection.</p>${details('Extension controls help',notice('Choose a device to see its installed extensions, including disabled extensions. Authorized higher roles can turn on, turn off or block without approval from the device user. Connected devices apply these controls automatically, including while signed out. Chrome restrictions may prevent enabling or uninstalling an extension. Chrome protects ExtSecure and organization-managed extensions from uninstall. Remove from inventory archives a record without uninstalling it.'))}<label class="check"><input type="checkbox" name="extension_removed" ${extensionRemoved?'checked':''}>Show removed or uninstalled extensions</label>${extensionDevice?table(shown,[['Extension',r=>`<strong data-no-translate>${esc(r.name)}</strong><div class="meta" data-no-translate>${esc(r.extension_key??'')}</div>`],['Version','version'],['Chrome status',r=>tag(r.status)],['Control',r=>r.control?.desired?`${tag(r.control.desired)} ${tag(r.control.status)}${r.control.error?'<p class="meta">'+esc(extensionControlError(r.control.error))+'</p>':''}`:'—'],['Connection',r=>r.device_id===current?'This Chrome profile':'Other profile'],['Last sync',r=>esc(date(r.last_sync))],['Actions',r=>`<div class="inventory-row-actions">${controls(r)}${r.inventory_removed?(devices.find(d=>d.id===r.device_id)?.inventory_removed?'Device removed':inventoryRemovalForm('extensions',r,true)):inventoryRemovalForm('extensions',r)}</div>`]], 'No extensions are recorded for this device. Connect Chrome extensions on that device to sync its inventory.'):notice('Select a device above to view only its extensions.')}<p class="meta">Remote actions apply automatically on a connected device with Chrome management permission. Offline devices remain pending until they reconnect. Chrome may require a native prompt for enabling or uninstalling. Browser restrictions and cancelled confirmations appear as failed actions. Removed extensions retain their security history.</p></section>${details('Device & Chrome connection',deviceConnection())}`;
}

function toast(text,error=false){const el=document.querySelector('#toast');clearTimeout(toastTimer);el.textContent=text;el.className=error?'error':'';el.setAttribute?.('role',error?'alert':'status');el.hidden=false;toastTimer=setTimeout(()=>el.hidden=true,error?10000:6500);}

function shell(content){
 dismissActionPanel({restore:false,focus:false});

  const item=VIEWS.find(r=>r[0]===view)??VIEWS[0];

  const nav=consoleNavigation(allowedViews(),view,icon);

  app.innerHTML=previewNotice+`<div class="workspace"><aside class="sidebar" aria-label="Extension navigation"><div class="console-brand-row">${brand()}${btn('Menu','toggle-navigation','small nav-toggle','aria-controls="console-nav" aria-expanded="false"')}</div>${nav}<div class="sidebar-account"><div class="row">${avatar(state.profile)}<div><strong>${esc(state.profile?.display_name)}</strong><div class="meta">${esc(state.profile?.role_label)}</div></div></div>${btn('Sign out','logout','ghost small')}</div></aside><div class="workspace-body"><header class="topbar"><div class="breadcrumbs"><span>Extension console</span><span>/</span><strong>${esc(item[1])}</strong></div><div class="row"><div data-connection-badge>${connectionBadge(connectionStatus)}</div><span class="meta" data-live-updates role="status">${esc(liveLabel)}</span>${tag('2FA verified')}${btn('Dark mode','toggle-theme','small',`data-theme-toggle aria-pressed="${resolvedTheme()==='dark'}"`)}${btn('Refresh','refresh','small')}${btn('Sign out','logout','small mobile-signout')}</div></header><main id="main" class="page" tabindex="-1"><div class="page-title"><div><div class="eyebrow">${item[3]} · ExtSecure</div><h1>${esc(item[1])}</h1><p>${esc(item[4])}</p></div>${view==='overview'&&can('scan')?btn('Check a page','go-scan','primary'):''}</div><div id="content" class="stack">${content}</div></main><footer class="footer"><span>ExtSecure ${VERSION} · ${translate('Chrome extension')}</span><span><time data-live-clock data-no-translate></time> · ${translate('Report periods')}: UTC</span></footer></div></div>`;

 installLiveClock(app);
}

async function renderAuth(){
 liveUpdates.stop();
 dismissActionPanel({restore:false,focus:false});

  const verifying=state.challenge,enrolling=state.enrollment;

  let content;

  if(state.registration_receipt&&!verifying&&!enrolling){
    content=registrationPendingPanel(state.registration_receipt,{notice,btn});
  }else if(enrolling){

    if(!qr)try{qr=(await send({type:'ENROLLMENT_QR'})).image;}catch(error){toast(error.message,true);}

    content=`<h1>Set up your authenticator</h1><p class="muted">Scan the QR code in your authenticator app, then verify a six-digit code.</p><div class="step"><span>02</span>Authenticator enrollment</div>${qr?`<img class="qr" src="${esc(qr)}" alt="Private QR code for ExtSecure authenticator enrollment">`:notice('Authenticator setup could not be loaded. Start registration again.','warning')}${manualSecret?details('Enter the setup key manually',`<p class="meta mb14">Use a time-based account named ExtSecure.</p><input aria-label="Authenticator setup key" value="${esc(manualSecret)}" readonly class="code" autocomplete="off">`):''}${form('register-verify',select('Requested role','role',[['normal_user','Normal user'],['manager','Manager'],['administrator','Administrator']])+field('Six-digit authenticator code','code','password','','required inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code"'),'Verify account','primary full')}<p class="auth-aside">Setup expires after 15 minutes. Access requires approval by a higher role.</p>${btn('Cancel registration','reset-auth','ghost full')}`;

  }else if(authMode==='recover'&&!verifying){
    content=passwordRecoveryForm({field,form,notice,username:authUsername})+`<button class="btn ghost full" data-auth-mode="login">Back to sign in</button>`;
  }else if(verifying){

    content=`<h1>Verify it’s you</h1><p class="muted">Use the current code from your authenticator app to complete sign-in.</p><div class="step"><span>02</span>Password accepted · Authenticator required</div>${form('verify',field('Six-digit authenticator code','code','password','','required inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code"'),'Verify and sign in','primary full')}${btn('Start sign-in again','reset-auth','ghost full')}<p class="auth-aside">The backend verifies both steps before granting access.</p>`;

  }else{

    const register=authMode==='register';

    content=`<h1>${register?'Create your account':'Welcome to ExtSecure'}</h1><p class="muted">${register?'Set up an account and authenticator, then request administrator approval.':'Sign in to your approved account to review browser security.'}</p><div class="tabs" role="group" aria-label="Account access">${['login','register'].map(mode=>`<button data-auth-mode="${mode}" class="${mode===authMode?'selected':''}" aria-pressed="${mode===authMode}">${mode==='login'?'Log in':'Register account'}</button>`).join('')}</div><div class="step"><span>01</span>${register?'Account details':'Your credentials'}</div>${form(register?'register':'login',field('Username','username','text',authUsername,'required autocomplete="username" maxlength="80"'+(register?' pattern="[a-z0-9][a-z0-9._\\-]{2,79}"':''))+field('Password','password','password','','required autocomplete="'+(register?'new-password':'current-password')+'"'+(register?' minlength="12" maxlength="128"':''))+(register?field('Confirm password','confirm','password','','required autocomplete="new-password" minlength="12" maxlength="128"')+notice('Choose at least 12 characters. Select your requested role at the authenticator step. A higher role must approve it.') : ''),register?'Set up authenticator':'Continue securely','primary full')}<p class="auth-aside">${register?'No invitation code required.':'Your reviewer sets account validity. If your session ends while your account is still valid, sign in again with the same account. Every role uses password and authenticator verification.'}</p>`;
    if(!register)content+=`<button class="btn ghost full" type="button" data-auth-mode="recover">Forgot password?</button>`;

  }

  app.innerHTML=previewNotice+(popup?`<header class="popup-header">${brand()}</header>`:'')+`<div class="auth-layout"><aside class="auth-story">${brand()}<div><div class="eyebrow">A calmer view of browser security</div><h1>Clear signals.<br>Confident decisions.</h1><p>Check destinations, investigate threats and keep the evidence together in your browser.</p></div><div class="stack"><div class="auth-proof">${icon('lock')}Approved accounts. Two required sign-in steps.</div><div class="auth-proof">${icon('file')}Local file hashing. Backend-owned risk scores.</div></div></aside><main id="main" class="auth-content"><div class="auth-card"><div class="auth-mobile-brand">${brand()}</div>${content}<div class="preferences-inline"><div class="mb14" data-connection-badge>${connectionBadge(connectionStatus)}</div>${details('Appearance, language and time',preferencesForm())}</div></div></main></div>`;

}

function activity(rows=[]){return !rows.length?empty('No recent activity','New scans and security decisions will appear here.'): `<div class="activity-list">${rows.slice(0,5).map(r=>`<div class="activity-item" data-live-key="event:${esc(r.id??r.created_at)}"><div class="activity-icon">${icon(r.event_type==='threat_detected'?'alert':'shield')}</div><div><p data-no-translate>${esc(r.message)}</p><div class="meta">${esc(date(r.created_at))}</div></div>${tag(r.severity)}</div>`).join('')}</div>`;}

function chart(rows=[]){

  if(!rows.length)return empty('Activity is unavailable');

  const max=Math.max(1,...rows.map(r=>Math.max(r.scans,r.high_risk))),last=rows.length-1;

  const points=key=>rows.map((r,i)=>`${30+i*460/Math.max(1,last)},${110-Number(r[key]??0)*85/max}`).join(' ');

  return `<svg class="chart" viewBox="0 0 520 145" role="img" aria-label="${esc(rows.length+' days of scan activity. '+rows.reduce((t,r)=>t+r.scans,0)+' total scans; '+rows.reduce((t,r)=>t+r.high_risk,0)+' high risk.')}" preserveAspectRatio="xMidYMid meet"><line class="gridline" x1="30" y1="25" x2="490" y2="25"/><line class="gridline" x1="30" y1="68" x2="490" y2="68"/><line class="gridline" x1="30" y1="110" x2="490" y2="110"/><polyline class="mainline" points="${points('scans')}"/><polyline class="riskline" points="${points('high_risk')}"/><text x="30" y="135">${esc(rows[0].date)}</text><text x="490" y="135" text-anchor="end">${esc(rows[last].date)}</text><text x="4" y="28">${max}</text><text x="12" y="113">0</text></svg><div class="legend"><span><span class="dot"></span>All scans</span><span><span class="dot risk-dot"></span>High / Critical</span></div>`;

}


async function overview(){

  const d=await api('overview'); pageData=d;

  return `${d.pending_alerts?`<div class="attention-strip"><span>Alerts need your review.</span>${btn('Review alerts','go-alerts','small')}</div>`:''}${metrics([['Total scans',d.total_scans,'Lifetime recorded checks','shield'],['High / Critical',d.high_risk,'Confirmed high-severity results','alert'],['Awaiting review',d.pending_alerts,'Open and acknowledged alerts','case'],['Devices seen',d.devices,`${number(d.extensions)} extension identities`,'device']])}${workflowActions()}<div class="grid2"><section class="panel"><div class="section-head"><h2>Activity over 14 days</h2><span class="meta">UTC · Recorded scans</span></div>${chart(d.daily_activity)}</section><section class="panel">${severityChart(d.severity_counts,{scope:'All time · Scans available to your account'})}</section></div><section class="panel"><div class="section-head"><h2>Recent security events</h2>${btn('View all','go-events','small ghost')}</div>${activity(d.recent_events)}</section><p class="overview-note">${d.total_scans?'The score reflects confirmed rules and available evidence. Low does not guarantee safety.':'There are no scans yet. Start with a page or downloaded file; its evidence will appear here.'}</p>`;

}

function resultCard(result,compact=false){
  pageData.inspectedScan=result;
  const summary=providerSummary(result),feedback=lookupFeedback(result);
  const feedbackForm=feedbackSubmission(result,{details,form,select,textarea,notice});
  const age=domainAgeText(result);
  const findings=result.findings?.length?`<h3>Recorded findings</h3><ul class="result-list">${result.findings.map(row=>`<li><strong data-no-translate>${esc(row.title)}</strong><br>${evidence(row.detail)}</li>`).join('')}</ul>`:'';
  const context=`<div class="stack">${age?`<p class="meta" data-no-translate>${esc(age)}</p>`:''}${findings}${result.unknown_codes?.length?notice('Unavailable checks: '+result.unknown_codes.join(', '),'warning'):''}<p class="meta">Reference <bdi data-no-translate>${esc(result.id??'')}</bdi></p>${btn('Download scan evidence','download-scan','small')}</div>`;
  return `${filenameWarning(result.local_filename_signal)}<section class="panel results stack ${compact?'compact-result ':''}risk-${summary.tone}" aria-label="VirusTotal result"><div class="result-heading"><h2>VirusTotal result</h2><span class="tag ${summary.tone}" aria-label="VirusTotal classification">${esc(summary.label)}</span></div><p class="meta">Classification reflects the malicious and suspicious counts in this VirusTotal report.</p><p class="code" data-no-translate>${esc(result.checked_url??result.target_display)}</p>${providerPanel(result,compact)}${riskPanel(result)}${notice(summary.message,summary.tone==='low'?'':'warning')}${result.containment?.active?notice('This threat is blocked. An administrator must review its incident before release.','warning'):''}${result.protection?.warning?notice(result.protection.warning,'warning'):''}${feedback?.warning?`<div class="notice warning">${esc(feedback.message)}${feedback.retry?`<p class="meta">Retry after <bdi>${number(feedback.retry)}</bdi> seconds.</p>`:''}${feedback.cached?'<p class="meta">Cached reputation result</p>':''}</div>`:''}${result.override_id?notice('An administrator exception applies. Original evidence remains recorded.','warning'):''}${details('Scan details',context)}${feedbackForm}</section>${compact?btn('Open evidence workspace','open-history','ghost full result-workspace'):explanationForm(result)}`;
}

function filenameWarning(signal){return signal?.warning?notice(signal.message+' Filename: '+signal.name,'warning'):'';}
function fileForm(){return form('file-scan',`<div class="drop-zone">${icon('download')}<h3>Choose a downloaded file</h3><p class="meta">File contents stay here. Only SHA-256 goes to the backend.</p><input aria-label="Downloaded file" name="file" type="file"><div data-filename-warning role="alert" hidden></div><p class="meta">Maximum 32 MiB · Nothing is uploaded automatically</p></div><div class="meta">Or paste an existing file hash</div>${field('SHA-256 hash','sha256','text','','placeholder="64 hexadecimal characters" autocomplete="off" maxlength="64"')}<p class="meta">The backend checks hash reputation with VirusTotal and records an explainable risk result.</p>`,'Check file hash','primary full');}

async function files(){return `<div class="grid-even"><section class="panel"><h2>File reputation check</h2>${fileForm()}</section><div class="stack">${scanResult?.target_kind==='download'?resultCard(scanResult):`<section class="panel stack"><h2>Before you open the file</h2>${notice('An unknown hash or unavailable lookup means Unknown. Never treat it as a clean file.','warning')}<p class="muted">Use a file you are authorized to check. Large files can be hashed separately and checked using their SHA-256 digest.</p>${btn('Review my history','go-myhistory','ghost')}</section>`}</div></div>`;}

function urlForm(value=''){return form('url-scan',field('Web address','target','url',value,'required placeholder="https://example.com/"')+check('Check this page path. Uncheck to scan the home page only.','includePath',true)+notice('The entered page path is checked by default. Query strings and fragments are removed. The displayed address is sent to VirusTotal; SecureScope RDAP receives only the registered domain.')+'<div id="clean-target" class="meta code"></div>','Check destination','primary full');}

function qrPanel(){return `<section class="panel stack"><h2>QR link safety check</h2><p class="muted">Decode a QR image locally. Review the destination, then check its reputation without opening the website.</p>${form('qr-decode','<label class="field">QR image<input name="qrImage" type="file" accept="image/png,image/jpeg,image/webp" required></label><p class="meta">PNG, JPEG or WebP · Maximum 8 MiB · One QR code per image · The image stays on this device.</p>','Read QR destination','primary full')}${qrLink?`<div class="stack"><h3>Review decoded destination</h3><p class="code" data-no-translate>${esc(qrLink.target)}</p><p class="meta" data-no-translate>Host: ${esc(qrLink.host)}</p>${notice('Query strings and fragments are removed. Only this displayed address is sent for checking. A QR code can conceal a phishing destination.','warning')}${form('qr-scan',check('Check this page path. Uncheck to scan the home page only.','includePath',true),'Check QR destination','primary full')}</div>`:''}</section>`;}
async function scan(){return `<div class="grid-even"><div class="stack"><section class="panel"><h2>Check a web destination</h2>${urlForm()}</section>${qrPanel()}</div><div class="stack">${scanResult?.target_kind==='url'?resultCard(scanResult):`<section class="panel stack"><h2>A private first step</h2>${notice('URL credentials are rejected. Only submitted destinations are reputation-checked. Approval requests keep the exact URL path, without query strings or fragments.')}<p class="muted">The toolbar popup can read the active page after you open the extension. New website visits are blocked before loading. Original destinations stay temporarily in browser memory; only explicit access requests reach the approval queue.</p></section>`}</div></div>`;}

const scanColumns=[['Destination','target_display'],['Policy risk',r=>tag(r.severity)],['Policy score',r=>r.score===null?'—':number(r.score)],['Assessment',r=>tag(r.completeness)],['Checked',r=>esc(date(r.created_at))],['Evidence',r=>btn('Inspect','inspect-scan','small',`data-id="${esc(r.id)}"`)]];

async function listPage(path,columns){const data=await api(path);pageData={rows:data};return `<section class="panel"><div class="section-head"><h2>Recorded results</h2><input id="filter" class="filter" type="search" aria-label="Filter recorded results" placeholder="Filter results…" aria-controls="records-table" aria-describedby="filter-count"></div><div id="records-table">${table(data,columns)}</div><p id="filter-count" class="meta mt14" role="status" aria-live="polite"><span>${number(data.length)}</span> <span>records returned</span></p><div id="filter-empty" hidden>${empty('No matching results','Change the search text to see more recorded results.')}</div><p class="meta">Filtering searches only the records returned in this view.</p></section>`;}

function selectRows(label,rows,current){return select(label,'selected',rows.map(r=>[r.id,`${short(r.title??r.name??r.target_display??r.username??r.id)} · ${r.status??r.severity??''}`]),current,'data-select-record');}

async function alerts(){const rows=await api('alerts');pageData={rows};const row=rows.find(r=>r.id===selected)??rows[0];selected=row?.id??'';return `<section class="panel">${table(rows,[['Threat','message'],['Risk',r=>tag(r.severity)],['Status',r=>tag(r.status)],['Detected',r=>esc(date(r.created_at))]])}</section>${row?`<section class="panel stack"><h2>Review an alert</h2>${selectRows('Alert',rows,selected)}${notice('Delivery outcomes are recorded under Security events. Changing status does not resend notifications.')}${row.status==='suppressed'?notice('This alert is suppressed by an administrator exception. Review the exception before running a new check.','warning'):can('alerts')?form('alert-status',select('New status','status',['open','acknowledged','resolved'],row.status)+reason(),'Record alert decision'):notice('Your role has view-only access.')}</section>`:''}`;}

async function scanHistory(personal=false){
 const path=personal?'my/scans':'scans',content=await listPage(path,scanColumns);
 pageData.personal=personal;pageData.chartSource=pageData.rows;pageData.chartAnchor=Date.now();
 pageData.chartScope=personal?'Your returned scan records':'Returned scan records authorised for your role';
 const filters=`<div class="severity-chart-filters">${select('Time window','chart_days',[['all','All returned records'],['7','Last 7 days'],['30','Last 30 days']])}${select('Check type','chart_kind',[['all','All check types'],['url','Websites'],['download','File hashes'],['ip','IP addresses'],['extension','Extensions']])}${select('Severity','chart_severity',[['all','All severities'],...['Low','Medium','High','Critical','Unknown'].map(level=>[level,level])])}</div>`;
 return `<section class="panel">${filters}<div id="scan-severity-chart" aria-live="polite">${severityChart(countSeverities(pageData.rows),{scope:pageData.chartScope})}</div><p class="meta">Chart filters and search apply to the records returned in this view. This may be a subset of your full history. Time windows use recorded timestamps.</p></section>`+content;
}

function updateScanCharts(root=app,data=pageData,filters=app){
 const query=filters.querySelector('#filter')?.value??'';
 const rows=filterScanRecords(data.chartSource,{days:filters.querySelector('[name="chart_days"]')?.value,kind:filters.querySelector('[name="chart_kind"]')?.value,severity:filters.querySelector('[name="chart_severity"]')?.value,query},data.chartAnchor);
 const chartTarget=root.querySelector('#scan-severity-chart'),records=root.querySelector('#records-table'),count=root.querySelector('#filter-count'),empty=root.querySelector('#filter-empty');
 if(chartTarget)chartTarget.innerHTML=severityChart(countSeverities(rows),{scope:data.chartScope+' · Current filters and search'});
 if(records)records.innerHTML=table(rows,scanColumns);
 if(count)count.textContent=rows.length+' / '+data.chartSource.length+' returned scans match';
 if(empty)empty.hidden=rows.length>0;
}


async function risks(){const d=await api('risk-policy');pageData=d;return `<div class="grid-even"><section class="panel stack"><h2>Severity levels</h2>${table(d.severity_bands,[['Risk',r=>tag(r.severity)],['Minimum','min_score'],['Maximum','max_score']])}${notice('Unknown means that no check could be assessed. It is separate from Low risk.','warning')}</section><section class="panel stack"><h2>How the score works</h2><p>Only confirmed signals contribute points. The backend caps the score at 100 and preserves missing checks in assessment completeness.</p><p class="meta">Policy ${esc(d.version)}</p></section></div><section class="panel"><h2>Points per confirmed signal</h2>${table(d.signals,[['Signal','title'],['Points','points'],['Explanation','description']])}</section>`;}

function websiteWhitelistPanel(entries,permanentOnly=false){

 const whitelist=permanentOnly?entries.filter(r=>r.permanent):entries;

 return `<section class="panel stack"><h2>${permanentOnly?'Permanent website whitelist':'Approved URL whitelist'}</h2>${permanentOnly?notice('Forever website approvals appear here and in Website access. Revoking an entry updates both views. Website access approval does not suppress threat alerts or change risk scores.'):''}${table(whitelist,[['Destination',r=>`<bdi class="code">${esc(r.target)}</bdi>`],['Reviewed by','reviewer'],['Reason','reason'],['Expires',r=>r.permanent?esc(translate('Forever')):esc(date(r.expires_at))]])}${can('access')&&whitelist.length?details('Revoke whitelist entry',form('access-revoke',select('Select whitelist entry','entry_id',whitelist.map(r=>[r.id,r.target]))+reason(),'Revoke access','danger')):''}</section>`;

}

async function overrides(){const [rows,audit,whitelist]=await Promise.all([api('overrides'),api('overrides/audit'),api('access/whitelist')]);pageData={rows};const row=rows.find(r=>r.id===selected)??rows[0];selected=row?.id??'';return `${websiteWhitelistPanel(whitelist,true)}<section class="panel stack">${notice('Exceptions change notification handling. They do not lower a score or erase the original finding.','warning')}${table(rows,[['Type','kind'],['Destination','target_display'],['Reason','reason'],['State',r=>tag(r.effective?'active':r.active?'expired':'inactive')],['Expires',r=>r.permanent?esc(translate('Forever')):esc(date(r.expires_at))]])}${details('Add a controlled exception',form('override-create',select('Match type','kind',['domain','url'])+field('Exact URL or domain','target','text','','required maxlength="4096"')+field('Expiry (UTC)','expires_at','datetime-local','','required')+reason(),'Save exception'))}${row?details('Deactivate an exception',selectRows('Exception',rows,selected)+form('override-deactivate',check('Deactivate this exception. Original risk evidence stays recorded.','confirmed'),'Deactivate exception','danger')):''}</section><section class="panel"><h2>Exception audit trail</h2>${table(audit,[['Action','action'],['Administrator','actor'],['Reason',r=>esc(r.details?.reason??'—')],['Time',r=>esc(date(r.created_at))]])}</section>`;}

async function reports(){const p=reportPeriod(period);const [stats,rows]=await Promise.all([api(`reports/monthly/stats?year=${p.year}&month=${p.month}`),api('reports/monthly')]);const report=rows.find(r=>r.period===period);pageData={stats,rows,report};return `${await intelligenceReports(can('reports'))}<details class="monthly-workspace" ${monthlyOpen?'open':''}><summary>Monthly analysis and saved reports</summary><div class="report-workspace"><section class="panel"><div class="section-head"><div><h2>Monthly evidence</h2><p class="meta">Choose a completed calendar month in UTC.</p></div><label class="field"><span>Report month</span><input type="month" name="period" id="report-period" value="${period}" min="2000-01" max="${completedMonth()}"></label></div>${metrics([['Scans',stats.total_scans,'Monthly total','shield'],['High / Critical',stats.high_risk_scans,'Recorded high-severity results','alert'],['Unknown',stats.severity_counts?.Unknown,'Unassessable checks','search'],['Alerts',stats.alerts_total,'Monthly alert records','case']])}</section><div class="grid-even"><section class="panel stack"><div class="section-head"><div><h2>Machine-learning review</h2><p class="meta">Isolation Forest · Daily activity</p></div>${tag('Evidence')}</div><p class="muted">Learns from 90 days before the selected month. Unusual activity supports investigation; it does not establish a threat or change scan risk.</p>${btn('Run monthly ML analysis','run-ml','primary')}<div id="ml-result">${empty('Run an activity review','Reports need no minimum activity history. Optional ML analysis requires 30 active historical days and three distinct observations.')}</div></section><section class="panel stack"><h2>AI-written monthly summary</h2><p class="muted">The backend combines aggregate statistics with the ML evidence. Saved summaries remain available here for administrator review.</p>${report?`<div class="row between">${tag(report.status)}<span class="meta">${esc(date(report.generated_at))}</span></div><h3 data-no-translate>${esc(report.subject)}</h3><label class="field"><span>Saved report body · Read only</span><textarea readonly rows="10" data-no-translate>${esc(report.body)}</textarea></label>${btn('Download report document','download-monthly-report','small')}`:can('reports')?btn('Generate LLM draft','generate-report','primary'):notice('Managers can review saved reports and ML results. Administrators prepare saved reports.')}</section></div><section class="panel"><h2>Saved report history</h2>${table(rows,[['Month','period'],['Status',r=>tag(r.status)],['Scans',r=>number(r.stats?.total_scans)],['Generated',r=>esc(date(r.generated_at))]])}</section></div></details>`;}

async function accounts(){
 const [requests,rows]=await Promise.all([api('admin/registrations'),api('admin/accounts')]);pageData={requests,rows};
 const review=requests.length?details('Review an access request',form('account-review',
  select('Registration','username',requests.map(r=>[r.username,r.username+' · '+r.role]),'', 'data-account-request')+
  select('Assign role','role',(state.profile.approvable_roles??[]).map(r=>[r,{normal_user:'Normal user',manager:'Manager',administrator:'Administrator'}[r]]),requestedRole(state.profile,requests[0]))+
  select('Decision','decision',['approve','reject'])+(can('account-validity')?accountValidityFields({select,field}):'')+
  check('I verified this person’s identity and authorized their access.','confirmed')+reason(),'Record access decision')):'';
 const managed=rows.filter(r=>r.role!=='head_administrator');
 const controls=state.profile.can_manage_accounts&&managed.length?
  details('Change account access',form('account-role',select('Account','username',managed.map(r=>r.username))+
   select('Role','role',[['normal_user','Normal user'],['manager','Manager'],['administrator','Administrator']])+
   select('Action','operation',['role','disable'])+check('I understand that Disable denies future sign-in and both actions revoke existing sessions.','confirmed')+reason(),'Apply access change')):'';
 const validityControls=can('account-validity')&&managed.length?details('Change account validity',form('account-validity',select('Account','username',managed.map(r=>r.username))+
   accountValidityFields({select,field})+check('I confirm this account validity change and understand that the user must sign in again.','confirmed')+reason(),'Save account validity')):'';
 return `<section class="panel stack">${notice('Approval pyramid: normal users → managers → administrators → head administrator. Higher roles may approve lower roles. Only the head changes existing account privileges. Every account requires 2FA.')}<h2>Pending registrations</h2><p class="meta">Only accounts that completed authenticator verification appear here. Administrators or higher can choose unlimited access or a future expiry and change it later. This list refreshes automatically while you are not editing a review.</p>${table(requests,[['Username','username'],['Requested role','role'],['Status',r=>tag(r.status)],['Requested',r=>esc(date(r.created_at))]])}${review}</section>
 <section class="panel stack"><h2>Approved accounts</h2>${table(rows,[['Username','username'],['Role','role_label'],['Account validity',r=>esc(accountValidityText(r,date))],['Access',r=>tag(r.account_expired?'Expired':r.access_active===false?'Unavailable':'Active')],['Source','source']])}${controls}${validityControls}</section>
 <section class="panel"><h2>Privilege guide</h2>${table([{role:'Normal user',access:'Check files and destinations; request website access; own history and guidance.'},{role:'Manager',access:'Review monitoring and reports; manage alerts, cases and normal-user approvals.'},{role:'Administrator',access:'Security operations, exceptions, privacy, manager approvals and report delivery.'},{role:'Head of Administrator',access:'All workflows, approval of administrators, account access control and own website requests.'}],[['Role','role'],['Access','access']])}</section>`;
}

async function blocks(){
 const rows=await api('threat-blocks');pageData={rows};
 const active=rows.filter(r=>r.active),releasable=active.filter(r=>r.case_status==='resolved');
 return metrics([['Active threat blocks',active.length,'High and Critical evidence','lock'],['Awaiting investigation',active.filter(r=>r.case_status!=='resolved').length,'Resolve the linked case first','case']])+`<section class="panel stack"><h2>Threat blocklist</h2>${notice('High and Critical results block the hostname immediately. Existing approvals and whitelist entries cannot bypass an active threat block.','warning')}${table(rows,[['Destination / file','target_display'],['Type','kind'],['Risk',r=>tag(r.severity)],['State',r=>tag(r.active?'blocked':'released')],['Investigation',r=>r.case_id?btn('Investigate','open-block-case','small',`data-id="${esc(r.case_id)}"`):'—'],['Updated',r=>esc(date(r.updated_at))]])}</section>${can('blocks')&&releasable.length?`<section class="panel stack"><h2>Release a reviewed block</h2>${form('block-release',select('Resolved investigation','block_id',releasable.map(r=>[r.id,r.target_display]))+reason()+check('I have reviewed the resolved investigation and accept this release.','confirmed',false,true),'Release threat block','danger')}<p class="meta">Resolving a case does not release its block. A new high-risk result blocks it again. Website approval is still required after release.</p></section>`:notice('Resolve the linked investigation before a manager, administrator or higher can release a block.')}${can('blocks')&&rows.some(r=>!r.active)?`<section class="panel stack"><h2>Reactivate a released block</h2>${form('block-reactivate',select('Released block','block_id',rows.filter(r=>!r.active).map(r=>[r.id,r.target_display]))+reason()+check('I confirm this destination must be blocked again.','confirmed',false,true),'Reactivate block','danger')}</section>`:''}`;
}

async function cases(){const [rows,scans,people]=await Promise.all([api('cases'),api('scans'),api('case-assignees')]);let row=rows.find(r=>r.id===selected)??rows[0];selected=row?.id??'';if(row)row=await api('cases/'+row.id);pageData={rows,row,people};const names=people.map(r=>r.username);const availableScans=scans.filter(s=>!rows.some(r=>r.scan_id===s.id));return `<section class="panel stack">${notice('Linked scan evidence is held during investigation. Resolving a case preserves its score and history.')}${incidentRulesPanel()}${table(rows,[['Case','title'],['Category','category_label'],['Risk',r=>tag(r.severity)],['Assigned to','assignee'],['Status',r=>tag(r.status)]])}${can('cases')&&availableScans.length&&names.length?details('Open an investigation',form('case-create',select('Source scan','scan_id',availableScans.map(r=>[r.id,`${r.severity} · ${r.target_display}`]))+field('Case title','title','text','','required minlength="8" maxlength="160"')+select('Assign to','assignee',names),'Open incident case')):''}</section>${row?`<section class="panel stack"><h2>Investigation workspace</h2>${row.category_label?notice(row.category_label+': '+row.guidance):''}${providerPanel(row)}${selectRows('Case',rows,selected)}<div class="row">${tag(row.status)}${tag(row.severity)}<span class="meta">Revision ${row.revision}</span>${btn('Inspect source evidence','inspect-scan','small',`data-id="${esc(row.scan_id)}"`)}</div><p class="meta">Affected device: ${evidence(row.device_name??row.device_id??'—')}</p>${row.containment?notice(row.containment.active?'Threat containment is active. Resolving this case does not release the block.':'The threat block was explicitly released.',row.containment.active?'warning':''):''}${row.resolution?`<h3>Recorded resolution</h3><p data-no-translate>${esc(row.resolution)}</p>`:''}${details('Investigation timeline',table(row.timeline??[],[['Action','action'],['Operator','actor'],['Time',r=>esc(date(r.created_at))]]))}<h3>Investigation notes</h3>${row.notes?.length?row.notes.map(n=>`<div class="risk-pill"><p data-no-translate>${esc(n.body)}</p><p class="meta mt14">${esc(n.author)} · ${esc(date(n.created_at))}</p></div>`).join(''):empty('No notes yet','Record evidence references without private URLs, passwords or personal details.')}${can('cases')?details('Add an investigation note',form('case-note',textarea('Note','body','','required minlength="8" maxlength="4000"'),'Add note'))+details('Update case or record resolution',form('case-status',select('Status','status',{'open':['open','investigating'],'investigating':['investigating','resolved','open'],'resolved':['resolved','open']}[row.status],row.status)+select('Assigned investigator','assignee',names,row.assignee)+reason(),'Update investigation')):''}</section>${incidentSafetyPanel(row,{notice,details,form,check,reason,can})}`:''}`;}

async function privacy(){const [rules,preview]=await Promise.all([api('privacy'),api('privacy/retention-preview')]);pageData={rules,preview};return `<section class="panel stack"><h2>Data collection and access</h2>${table(rules.inventory,[['Data','data'],['Stored','stored'],['Purpose','purpose']])}<p class="meta">${esc(rules.retention_scope)}</p>${notice(rules.note_guidance??'Keep personal information, passwords and private URLs out of notes.')}${form('privacy-save',textarea('Collection purpose','collection_purpose',rules.collection_purpose,'required minlength="15" maxlength="1000"')+field('Scan retention period (days)','retention_days','number',rules.retention_days,'required min="7" max="3650"')+check('Retain and display hostnames in URL scan results.','show_hostnames',rules.show_hostnames)+reason(),'Save privacy rules')}</section><section class="panel stack"><h2>Retention preview</h2>${metrics([['Eligible scans',preview.eligible_scans,'Past the retention cutoff','clock'],['Held for cases',preview.protected_case_scans,'Investigation evidence is preserved','case'],['Retention days',rules.retention_days,'Configured period','lock']])}<p class="meta">Cutoff ${esc(date(preview.cutoff))}. Saved monthly reports remain snapshots.</p><p class="meta">Navigation observations eligible for removal: ${number(preview.eligible_navigation_observations??0)}</p>${preview.eligible_scans||preview.eligible_navigation_observations?form('retention-apply',notice('This permanently deletes eligible scan evidence. Review the preview and any applicable retention requirements before proceeding.','warning')+check('Permanently delete the eligible scan and navigation evidence shown in this preview.','confirmed'),'Permanently apply retention','danger'):notice('No scan records are currently eligible for deletion.')}</section>`;}

const fixtures=[{name:'Confirmed malicious URL',expected:'threat',signals:[{code:'malicious_url',status:'detected'}]},{name:'Clear URL check',expected:'benign',signals:[{code:'malicious_url',status:'clear'}]},{name:'Unavailable lookup',expected:'unknown',signals:[{code:'malicious_url',status:'unknown'}]}];

async function evaluation(){const rows=await api('evaluations');pageData={rows};const row=rows.find(r=>r.id===selected)??rows[0];selected=row?.id??'';return `<section class="panel stack">${notice('Synthetic scoring scenarios measure rule behavior, not real-world malware detection accuracy. Unknown outcomes are reported separately.')}${details('Run a labelled scoring evaluation',form('evaluation-run',field('Dataset version','dataset_version','text','synthetic-example-v1','required maxlength="80"')+textarea('Labelled scenarios (JSON)','scenarios',JSON.stringify(fixtures,null,2),'required class="code-editor"')+'<p class="meta">Replace the sample with reviewed scenarios. Scenario names must not contain private identifiers.</p>','Compare policy with baseline'))}${table(rows,[['Dataset','dataset_version'],['Policy','policy_version'],['Run time',r=>esc(date(r.created_at))]])}</section>${row?`<section class="panel stack"><h2>Evaluation results</h2>${selectRows('Run',rows,selected)}${['current','baseline'].map(label=>{const r=row.results[label];return `<h3>${label==='current'?'Active policy':'Baseline policy'}</h3>${metrics([['True positives',r.true_positives,'Expected threat flagged'],['False positives',r.false_positives,'Benign scenario flagged'],['Missed threats',r.false_negatives,'Expected threat below threshold'],['Unknown',r.unknown_outcomes,'Unassessable outcome']])}<p class="meta">Precision: ${r.precision??'unavailable'} · Recall: ${r.recall??'unavailable'} · Coverage: ${Math.round(r.coverage*100)}%</p>${table(r.scenarios,[['Scenario','name'],['Expected','expected'],['Result',r=>tag(r.severity)],['Prediction','prediction']])}`;}).join('')}${(row.results.recommendations??[]).map(r=>notice(r.action)).join('')}${btn('Download evaluation evidence','download-evaluation')}</section>`:''}`;}

async function usability(){const rows=await api('usability');pageData={rows};const row=rows.find(r=>r.id===selected)??rows[0];selected=row?.id??'';return `<section class="panel stack">${notice('Record actual walkthroughs and observations. A code check alone does not establish accessibility conformance.')}${details('Record a usability or accessibility check',form('usability-create',field('Task tested','task','text','','required minlength="8" maxlength="200"')+select('Category','category',[['keyboard','Keyboard navigation'],['contrast','Colour contrast'],['screen_reader','Screen reader'],['comprehension','Understanding risk'],['workflow','Task workflow']])+select('Observed outcome','outcome',['passed','failed','blocked'])+textarea('Observation','observation','','required minlength="8" maxlength="2000"'),'Record test'))}${table(rows,[['Task','task'],['Category','category'],['Outcome',r=>tag(r.outcome)],['Status',r=>tag(r.status)],['Observation','observation']])}${row?details('Record a fix or verified retest',selectRows('Test record',rows,selected)+form('usability-status',select('Issue status','status',['open','fixed','verified'],row.status)+textarea('Fix or retest evidence','verification',row.verification??'','required minlength="8" maxlength="2000"'),'Update record')):''}</section>`;}

async function guidance(){const p=await api('risk-policy');return `<div class="grid-even"><section class="panel body-copy"><h2>A useful first workflow</h2><ol><li>Open the toolbar popup and review the current site.</li><li>Choose Check destination to submit a cleaned URL, or select a downloaded file for local hashing.</li><li>Read the severity, assessment completeness and confirmed findings together.</li><li>Escalate High or Critical evidence to an administrator; keep Unknown outcomes visible.</li></ol><p>New website visits require approval. A one-visit grant opens once; a whitelisted URL can be revisited until expiry or revocation. Reputation checks still run only when you choose them, and downloaded files are never read automatically.</p></section><section class="panel body-copy"><h2>Understand the result</h2><p><strong>Low:</strong> Few confirmed signals in the checks performed. It does not guarantee safety.</p><p><strong>Medium:</strong> Review findings and avoid unnecessary exposure.</p><p><strong>High / Critical:</strong> The hostname or file hash is added to the threat blocklist. Website access is blocked even when previously approved. Investigate the evidence before requesting release; file hash blocking does not prevent local file execution.</p><p><strong>Unknown:</strong> The required information was unavailable. Retry later or use another approved investigation method.</p>${table(p.severity_bands,[['Risk',r=>tag(r.severity)],['Minimum score','min_score']])}</section></div><section class="panel body-copy"><h2>Keep decisions accountable</h2><p>Administrators can acknowledge threats, link evidence to a case and record a resolution. Exceptions affect notifications while retaining the original risk result. </p><p>Monthly AI summaries are drafts that need review. Machine learning highlights unusual activity; it does not prove that malware is present.</p><div class="row">${btn('Review my account','go-account')}${can('scan')?btn('Check a file','go-files','primary'):''}</div></section>`;}

async function account(){return passwordChangeForm({field,form,notice,details})+deviceConnection()+`<div class="grid-even"><section class="panel stack"><h2>Your account</h2><div class="profile-logo-row">${avatar(state.profile,true)}<div><h3>Profile logo</h3><p class="meta">Your logo is saved for this account in this Chrome profile only.</p></div></div>${form('account-logo',field('Choose profile logo','logo','file','','accept="image/png,image/jpeg,image/webp" required aria-describedby="logo-help"')+'<p id="logo-help" class="meta">PNG, JPG or WebP · up to 2 MiB. The image is cropped to a square and resized before saving.</p>','Save logo','small')}${state.profile.logo?btn('Remove logo','remove-account-logo','small'):''}${table([{label:'Account',value:state.profile.display_name},{label:'Username',value:state.profile.username},{label:'Role',value:state.profile.role_label},{label:'Account validity',value:accountValidityText(state.profile,date)}],[['Detail','label'],['Value','value']])}${notice('Password and authenticator verification completed for this session.','success')}${btn('Sign out on this browser','logout')}</section><section class="panel stack"><h2>Your approved access</h2><p class="muted">Your role is assigned by the Head of Administrator. Contact that account owner when your responsibilities change.</p><div class="row">${state.profile.views.map(v=>`<span class="tag">${esc(v)}</span>`).join('')}</div><p class="meta">Sessions are stored in Chrome’s memory-only extension storage. Passwords and authenticator secrets are not saved by the extension.</p></section></div>`;}



function preferencesForm(){const prefs=getPreferences();return form('preferences',`<div class="fields appearance-fields">${select('Appearance','theme',THEMES,prefs.theme)}${select('Table size','tableSize',TABLE_SIZES,prefs.tableSize)}${select('Language','language',LANGUAGES,prefs.language)}${select('Time zone','timeZone',TIME_ZONES,prefs.timeZone)}</div><div class="motion-setting"><label class="motion-option"><span><strong>Interface animations</strong><span class="meta motion-description">Use gentle page transitions and theme effects.</span></span><span class="motion-switch"><input type="checkbox" role="switch" name="animations" aria-describedby="motion-help" ${prefs.animations?'checked':''}><span aria-hidden="true"></span></span></label><p class="meta" id="motion-help">Saves automatically. Your device’s reduced-motion setting always takes priority.</p></div>`,'Save preferences','small');}

async function settings(){const storage=['head_administrator','administrator'].includes(state.profile?.role)?databasePanel(await api('database/status')):'';return `<section class="panel stack"><h2>Appearance, language and time</h2><p class="muted">Arabic and English are supported. Times follow your selected zone; monthly report boundaries stay in UTC.</p>${preferencesForm()}${notice('These settings apply to the popup, console and blocked-page screen.')}${notice('Recorded evidence and administrator notes keep their original language.')}</section>`+connectionPanel(connectionStatus,connectionResult)+storage;}

async function access(){

 const [rows,whitelist,health]=await Promise.all([api('access/requests'),api('access/whitelist'),(quietReadCache?Promise.resolve(quietReadCache.health):send({type:'HEALTH'}).catch(()=>({status:'offline'})))]);pageData={rows,whitelist};
 const deploymentNotice=health?.status==='update_required'?notice(connectionMessage(health),'warning'):'';

 const pending=reviewableAccessRequests(rows,Date.now(),state.profile);

 const request=`<section class="panel"><h2>Request access</h2>${form('access-request',field('Destination','target','url','','required maxlength="2048" placeholder="https://example.com/approved-path"')+textarea('Request reason','reason','','required minlength="8" maxlength="1000"'),'Request access')}</section>`;

 const review=`<section class="panel"><div class="section-head"><h2>Review request</h2><span class="meta"><bdi>${number(pending.length)}</bdi> <span>Awaiting review</span></span></div>${pending.length?form('access-review',select('Select request','request_id',pending.map(r=>[r.id,r.target+' · '+r.requester]))+select('Decision','decision',[['approve','Approve request'],['reject','Reject request']])+select('Approval duration','duration',[['24','24 hours'],['168','7 days'],['forever','Forever (whitelist)']],'','required')+reason()+check('Confirm you have reviewed the destination and the business need.','confirmed',false,true),'Submit decision'):empty('No pending requests','Administrators can review their own and all other website requests. Managers can review normal-user requests.')}</section>`;

 const help=`<section class="panel help-copy"><h2>How access works</h2><p><strong>Website stays blocked until approval.</strong></p><p>Administrators can review their own and all other website requests. Managers can review normal-user requests.</p><p>Temporary approval allows repeat visits for 24 hours or 7 days. After expiry, request access again. Forever adds the URL to the shared whitelist until revoked.</p><p>The exact scheme, host, port and path are approved. Query strings and fragments are not stored in approval requests.</p><p>Managing website approval does not change risk scores or suppress threat alerts.</p></section>`;

 return deploymentNotice+`<div class="task-grid">${can('access')?review:request}<div class="task-aside">${can('access')?request:''}${help}</div></div><section class="panel"><h2>Access requests</h2>${table(rows,[['Destination',r=>`<bdi class="code">${esc(r.target)}</bdi>`],['Requester',r=>`${evidence(r.requester)}<div class="meta">${esc(translate(({normal_user:'Normal user',manager:'Manager',administrator:'Administrator',head_administrator:'Head of Administrator'})[r.requester_role]??r.requester_role))}</div>`],['Status',r=>tag(r.status)+(r.decision?`<div class="meta">${esc(translate(r.decision))}</div>`:'')],['Reason','reason'],['Requested',r=>esc(date(r.created_at))],['Expires',r=>r.permanent?esc(translate('Forever')):esc(date(r.expires_at))]])}</section>${websiteWhitelistPanel(whitelist)}`;

}



async function userFeedbackPage(){
 const reviewer=['head_administrator','administrator'].includes(state.profile?.role);
 const rows=await api(`feedback?${feedbackStatus?'status='+feedbackStatus+'&':''}limit=50&offset=${feedbackOffset}`);
 const row=rows.find(r=>r.id===selected)??rows[0];selected=row?.id??'';
 pageData={rows,row,personal:state.profile?.role==='normal_user'};
 return `<section class="panel stack"><h2>${reviewer?'Review user feedback':'My security feedback'}</h2>${notice('Feedback is linked to original scan evidence. Review decisions do not automatically change scores, exceptions or threat blocks.')}${select('Filter status','feedback_status',[['','All feedback'],['pending','Pending review'],['reviewed','Reviewed']],feedbackStatus)}${table(rows,[['Destination','target_display'],['Risk',r=>tag(r.severity)],['Feedback type',r=>esc(r.category==='suspicious_result'?'Suspicious result':'Warning challenge')],['Submitted by','reporter'],['Status',r=>tag(r.status)],['Submitted',r=>esc(date(r.created_at))]])}<div class="row">${btn('Previous','feedback-previous','small',feedbackOffset?'':'disabled')}${btn('Next','feedback-next','small',rows.length===50?'':'disabled')}</div></section>${row?`<section class="panel stack"><h2>Feedback details</h2>${selectRows('Feedback',rows,selected)}<p class="meta">Scan reference: <bdi data-no-translate>${esc(row.scan_id)}</bdi></p>${btn('Inspect original scan','inspect-scan','small',`data-id="${esc(row.scan_id)}"`)}<h3>User explanation</h3><p class="feedback-copy" data-no-translate>${esc(row.message)}</p>${row.status==='reviewed'?`<h3>Administrator decision</h3><p>${esc(FEEDBACK_OUTCOMES.find(([key])=>key===row.outcome)?.[1]??row.outcome)}</p><p class="feedback-copy" data-no-translate>${esc(row.review_note)}</p><p class="meta">${esc(row.reviewed_by)} · ${esc(date(row.reviewed_at))}</p>`:reviewer?form('feedback-review',select('Review outcome','outcome',FEEDBACK_OUTCOMES)+textarea('Review explanation','review_note','','required minlength="10" maxlength="2000"')+notice('Review the original evidence before recording a decision. Any block release requires the existing separate investigation workflow.'),'Record review'):notice('Waiting for administrator review. Existing protections remain active.')}</section>`:''}`;
}

async function userSuggestionsPage(){
 const rows=await api(`suggestions?${suggestionStatus?'status='+suggestionStatus+'&':''}limit=50&offset=${suggestionOffset}`);
 const row=rows.find(r=>r.id===selected)??rows[0];selected=row?.id??'';pageData={rows,row};
 return suggestionsPanel({rows,row,reviewer:['head_administrator','administrator'].includes(state.profile?.role),status:suggestionStatus,offset:suggestionOffset},{form,field,select,textarea,notice,details,table,tag,btn,date,selectRows});
}

const renderers={suggestions:userSuggestionsPage,feedback:userFeedbackPage,blocks,access,settings,overview,scan,files,alerts,history:()=>scanHistory(false),myhistory:()=>scanHistory(true),risks,overrides,reports,accounts,cases,privacy,evaluation,usability,guidance,account,

 findings:()=>listPage('findings',[['Finding','title'],['Risk',r=>tag(r.severity)],['Points','points'],['Evidence','detail'],['Detected',r=>esc(date(r.created_at))],['Scan',r=>btn('Inspect','inspect-scan','small',`data-id="${esc(r.scan_id)}"`)]]),

 devices:devicesPage,

 extensions:extensionsPage,

 events:()=>listPage('events',[['Event','message'],['Risk',r=>tag(r.severity)],['Device',r=>`<span data-no-translate>${esc(r.device_name??'Not recorded')}</span>${r.device_id?`<div class="meta" data-no-translate>${esc(r.device_id)}</div>`:''}`],['User',r=>evidence(r.username??'Not recorded')],['Website / file',r=>evidence(r.target_display??'-')],['Actor','actor'],['Decision / reason','reason'],['Channel','channel'],['Time',r=>esc(date(r.created_at))]])};

function recoveryContent(error){
 if(error.code!=='EXTENSION_UPDATE_REQUIRED')return notice(error.message,'error')+btn('Try again','refresh');
 pageData={};
 return `<section class="panel stack"><h2>Update the extension connection</h2>${notice(error.message,'warning')}<p class="meta"><span>Console version</span> <bdi data-no-translate>${esc(VERSION)}</bdi> · <span>Worker version</span> <bdi data-no-translate>${esc(state?.version??'Unknown')}</bdi></p>${btn('Restart ExtSecure','restart-extension','primary')}<p class="meta">After restarting, close this tab and reopen the console from the ExtSecure icon. Sign in again if prompted.</p></section>`;
}

async function renderView(){lastQuietFingerprint='';quietRetry=false;if(state.profile&&!popup&&!document.hidden)liveUpdates.start();const sequence=++requestSequence;if(!state.profile){await renderAuth();return;}if(popup){await renderPopup();return;}if(!allowedViews().some(r=>r[0]===view))view=allowedViews()[0]?.[0]??'account';loading=true;shell('<div class="pending"><div class="stack"><div class="spinner" aria-hidden="true"></div><p role="status">Loading recorded evidence…</p></div></div>');try{const html=await renderers[view]();if(sequence===requestSequence){const previous=renderedView;shell(html);if(previous!==view)animateSection(document.querySelector('#main'),{from:previous,to:view,order:allowedViews().map(row=>row[0])});if(previous!==view&&view==='overview')animateDashboard(document.querySelector('#main'));renderedView=view;document.querySelector('#main')?.focus({preventScroll:true});}}catch(error){if(sequence===requestSequence&&!await handleExpiredSession(error))shell(recoveryContent(error));}finally{loading=false;if(queuedView&&!busy){const next=queuedView;queuedView='';navigate(next);}}}

async function renderPopup(){
 dismissActionPanel({restore:false,focus:false});

  if(inventoryRecovery()){app.innerHTML=previewNotice+`<main id="main" class="popup-main stack">${brand()}${notice(state.profile.inventory.pending?'Device added. Waiting for administrator approval.':state.profile.inventory.blocked?'This device is blocked. Contact an administrator.':'Click Add this device in My account to continue.','warning')}${btn('Open My account','open-account','primary')}${can('inventory')?btn('Open device inventory','open-devices'):''}${btn('Sign out','logout')}</main>`;return;}

  let active={};try{active=await send({type:'ACTIVE_TAB'});}catch{}

  pageData.active=active;

  const page=`<section class="popup-destination"><p class="popup-label">Current page</p><h1 data-no-translate>${esc(active.host||translate('Choose a web page'))}</h1><p class="code" data-no-translate>${esc(active.url?privateTarget(active.url,true):'')}</p><p class="meta">The page path is included. Query strings and fragments are removed.</p>${btn('Check current destination','scan-active','primary full',active.url?'':'disabled')}</section><div class="popup-actions">${btn('File check','toggle-file')}${btn('QR check','toggle-qr')}${btn('Dashboard','open-console')}</div><div id="popup-file" hidden><section class="panel">${fileForm()}</section></div><div id="popup-qr" hidden>${qrPanel()}</div><div id="popup-result" aria-live="polite">${scanResult?resultCard(scanResult,true):''}</div>`;

  app.innerHTML=previewNotice+`<header class="popup-header"><div class="row between">${brand()}${tag('2FA verified')}</div></header><main id="main" class="popup-main">${page}</main><div class="popup-preferences"><div data-connection-badge>${connectionBadge(connectionStatus)}</div>${btn('Website access','open-access','ghost small')}</div><div class="popup-account">${details('Account & settings',`<div class="row">${avatar(state.profile)}<p class="meta"><bdi data-no-translate>${esc(state.profile.username)}</bdi> · <span>${esc(state.profile.role_label)}</span></p></div><div class="row">${btn('My account','open-account','small')}${btn('Settings','open-settings','small')}${btn('Sign out','logout','ghost small')}</div><p class="meta mt14">ExtSecure ${VERSION} · <bdi data-no-translate>${esc(getPreferences().timeZone)}</bdi></p>`)}</div>`;

}

function navigate(key){if(loading||busy){queuedView=key;return;}if(!allowedViews().some(r=>r[0]===key)){toast('This view is not available for your assigned role.',true);return;}if(key==='extensions'&&view!==key)extensionDevice='';view=key;selected='';pageData={};window.history.replaceState(null,'','#'+key);renderView();}

async function handleExpiredSession(error){if(error.status!==401||!state.profile)return false;state={};pageData={};devicePairing=null;scanResult=null;selected='';manualSecret='';qr='';authMode='login';queuedView='';connectionStatus='unchecked';requestSequence++;await renderAuth();toast(translate('Your session ended. Sign in again with your password and authenticator.'),true);return true;}

function applyTableSize(size){setPreferences({...getPreferences(),tableSize:size});for(const input of app.querySelectorAll?.('select[data-table-size],select[name="tableSize"]')??[])input.value=size;}
async function savePreferences(preferences){const saved=await send({type:'SAVE_PREFERENCES',preferences});if(preferences.tableSize!==getPreferences().tableSize)await saveTableSize(preferences.tableSize);return {...saved,tableSize:preferences.tableSize};}
async function commit(path,body){await api(path,'POST',body);await renderView();toast('Saved. The backend recorded the decision.');}

async function mutation(task,element){if(busy)return;busy=true;setActionPanelBusy(true);const previousLabel=element?.innerHTML;if(element){element.disabled=true;element.setAttribute('aria-busy','true');element.textContent=translate('Working…');}try{await task();}catch(error){if(!await handleExpiredSession(error)){if(error.code==='EXTENSION_UPDATE_REQUIRED'){shell(recoveryContent(error));return;}const alert=element?.closest('form')?.querySelector('.form-error');if(alert){alert.textContent=error.message;alert.hidden=false;alert.focus({preventScroll:true});}else toast(error.message,true);}}finally{busy=false;setActionPanelBusy(false);if(element){element.disabled=false;element.removeAttribute('aria-busy');if(element.isConnected)element.innerHTML=previousLabel;}if(queuedView&&!loading){const next=queuedView;queuedView='';navigate(next);}}}

app.addEventListener('click',async event=>{
 if(handleActionPanelClick(event,{isBusy:()=>busy||loading}))return;

  const button=event.target.closest('button');if(!button)return;

  if(button.dataset.view)return navigate(button.dataset.view);

  if(button.dataset.authMode){if(busy||loading)return;authUsername=app.querySelector('[name="username"]')?.value?.trim()??authUsername;authMode=button.dataset.authMode;return renderAuth();}

  const action=button.dataset.action;if(!action)return;

  if(action==='open-device-extensions'||action==='back-extension-devices'){if(busy||loading)return;extensionDevice=action==='open-device-extensions'?button.dataset.deviceId:'';await renderView();return;}

  if(action==='toggle-navigation')return toggleConsoleNavigation(app.querySelector('.sidebar'),button);

  if(action.startsWith('go-'))return navigate(action.slice(3));

  if(busy)return;

  await mutation(async()=>{

    if(action==='registration-continue'){authUsername=state.registration_receipt?.username??'';await send({type:'REGISTRATION_CONTINUE'});state=await send({type:'STATE'});authMode='login';await renderAuth();return;}
    if(action==='remove-account-logo'){await send({type:'SAVE_ACCOUNT_LOGO',logo:null});state=await send({type:'STATE'});await renderView();toast('Profile logo removed.');return;}

    if(action==='toggle-theme'){const prefs=getPreferences();setPreferences(await savePreferences({...prefs,theme:resolvedTheme()==='dark'?'light':'dark'}));return;}

    if(action==='restart-extension'){toast('Restarting ExtSecure. Reopen it from the Chrome extension icon and sign in.');restartExtension();return;}

    if(action==='sync-inventory'){

      if(!isExtension)throw new Error('Chrome inventory requires loading the extension.');

      // Start within the click gesture, inside the error handler. Registration

      // is independent of the permission prompt, including a declined prompt.

      await requestInventoryPermission();
      let result;
      try{result=await send({type:'SYNC_INVENTORY'});}
      catch(error){
        try{state=await send({type:'STATE'});await renderView();}catch{/* Retain the original inventory failure. */}
        throw error;
      }
      state=await send({type:'STATE'});await renderView();toast(result.installed_count+' installed extensions synced: '+result.enabled_count+' enabled, '+(result.installed_count-result.enabled_count)+' disabled.');

    }

    if(action==='pair-created'){await send({type:'PAIR_DEVICE',code:devicePairing.pairing_code});devicePairing=null;state=await send({type:'STATE'});await renderView();toast('Chrome profile linked. Open Extensions to connect the enabled inventory.');}

    if(action==='open-account')await send({type:'OPEN_CONSOLE',view:'account'});

    if(action==='refresh'){state=await send({type:'STATE'});await renderView();}

    if(action==='open-devices')await send({type:'OPEN_CONSOLE',view:'devices'});

    if(action==='open-settings')await send({type:'OPEN_CONSOLE',view:'settings'});

    if(action==='open-access')await send({type:'OPEN_CONSOLE',view:'access'});

    if(action==='check-connection')await checkConnection();

    if(action==='open-history')await send({type:'OPEN_CONSOLE',view:state.profile.role==='normal_user'?'myhistory':'history'});

    if(action==='download-scan'){if(!pageData.inspectedScan)throw new Error('Open a scan result before exporting evidence.');download(scanEvidenceExport(pageData.inspectedScan),'extsecure-scan-'+pageData.inspectedScan.id+'.json');}

    if(action==='open-console')await send({type:'OPEN_CONSOLE'});

    if(action==='apply-extension-controls'){const result=await send({type:'APPLY_EXTENSION_CONTROLS'});await renderView();toast(result.control_results?.some(r=>r.status==='failed')?'Some actions could not be applied. Review extension control status.':'Pending extension controls checked.');}
    if(action==='toggle-qr')document.querySelector('#popup-qr').hidden=!document.querySelector('#popup-qr').hidden;
    if(action==='toggle-file')document.querySelector('#popup-file').hidden=!document.querySelector('#popup-file').hidden;

    if(action==='reset-auth'){await send({type:'RESET_AUTH'});state={};manualSecret='';qr='';await renderAuth();}

    if(action==='logout'){devicePairing=null;try{await send({type:'LOGOUT'});}finally{state={};scanResult=null;manualSecret='';qr='';pageData={};await renderAuth();}}

    if(action==='scan-active'){scanResult=await send({type:'SCAN_URL',target:pageData.active.url,includePath:true});await renderPopup();}

    if(action==='open-block-case'){if(!allowedViews().some(r=>r[0]==='cases'))throw new Error('Incident access is not available for this role.');view='cases';selected=button.dataset.id;pageData={};window.history.replaceState(null,'','#cases');await renderView();return;}
    if(action==='feedback-next'||action==='feedback-previous'){feedbackOffset=Math.max(0,feedbackOffset+(action==='feedback-next'?50:-50));selected='';await renderView();return;}
    if(action==='suggestion-next'||action==='suggestion-previous'){suggestionOffset=Math.max(0,suggestionOffset+(action==='suggestion-next'?50:-50));selected='';await renderView();return;}
    if(action==='inspect-scan'){const r=await api((pageData.personal?'my/scans/':'scans/')+button.dataset.id);shell(resultCard(r)+btn('Back to results','refresh'));}

    if(action==='run-ml'){const p=reportPeriod(period),r=await api(`reports/monthly/ml?year=${p.year}&month=${p.month}`);pageData.ml=r;document.querySelector('#ml-result').innerHTML=r.status==='ready'?notice(`${r.unusual_days.length} unusual days. ${r.active_training_days} active historical days. These results support review, not a threat verdict.`)+table(r.daily_results,[['Day','date'],['Scans','scans'],['Unusual','unusual']])+notice(r.limitation,'',true)+btn('Download ML evidence','download-ml','small'):notice(r.reason??'Insufficient historical observations.','warning')+btn('Download ML evidence','download-ml','small');}

    if(action==='generate-report'){await api('reports/monthly/generate','POST',reportPeriod(period));await renderView();toast('The AI draft was saved. The report is available for review in this console.');}


    if(action==='download-ai-report')await downloadPeriodReport(button.dataset.id,button.dataset.format??'json');
    if(action==='download-monthly-report'){if(!pageData.report)throw new Error('Select a saved report first.');downloadReportDocument(pageData.report);}

    if(action==='download-ml')download(pageData.ml,'extsecure-ml-'+period+'.json');

    if(action==='download-evaluation')download(pageData.rows.find(r=>r.id===selected),'extsecure-evaluation.json');

  },button);

});

app.addEventListener('submit',async event=>{

  event.preventDefault();const f=event.target,action=f.dataset.form;if(!action)return;const submit=f.querySelector('[type="submit"]'),data=Object.fromEntries(new FormData(f));const error=f.querySelector('.form-error');if(error)error.hidden=true;if(busy)return;

  await mutation(async()=>{

    if(action==='account-logo'){const file=f.querySelector('[name="logo"]').files[0];const logo=await prepareLogo(file);await send({type:'SAVE_ACCOUNT_LOGO',logo});state=await send({type:'STATE'});await renderView();toast('Profile logo saved.');}

    else if(action==='device-connect'){

      if(!isExtension)throw new Error('Load ExtSecure in Chrome to add this device.');

      if(!state.profile?.inventory?.linked&&!['trusted','blocked'].includes(data.initial_access))throw new Error('Choose Trusted device or Blocked device before adding this device.');

      const message={type:'CONNECT_DEVICE',name:data.name,ip_address:data.ip_address};

      if(data.initial_access)message.initial_access=data.initial_access;

      const result=await send(message);f.reset();state=await send({type:'STATE'});await renderView();

      toast(result.pending?'Device added. Waiting for administrator approval.':result.blocked?'Device added as blocked. An administrator must allow it before scans or website access.':result.inventory_status==='ready'?result.enabled_count+' enabled Chrome extensions connected.':result.inventory_status==='retry_required'?'Device connected. Click Refresh devices & extensions to retry inventory sync.':'Device connected. Click Connect Chrome extensions to include the other extensions.',result.inventory_status==='retry_required');

    }

    else if(action==='device-add'){devicePairing=await api('inventory/devices','POST',{name:data.name,ip_address:data.ip_address,operating_system:data.operating_system,reason:data.reason});f.reset();state=await send({type:'STATE'});await renderView();}

    else if(action==='device-pair'){await send({type:'PAIR_DEVICE',code:data.code});f.reset();devicePairing=null;state=await send({type:'STATE'});await renderView();toast('Chrome profile linked.');}

    else if(action==='device-status'||action==='device-code'){const row=pageData.rows.find(r=>r.id===data.device_id);if(!row)throw new Error('Refresh device inventory first.');const path='inventory/devices/'+row.id+'/'+(action==='device-status'?'status':'pairing-code'),body={expected_revision:row.revision,reason:data.reason};if(action==='device-status')body.blocked=data.blocked==='true';const result=await api(path,'POST',body);if(action==='device-code')devicePairing=result;state=await send({type:'STATE'});await renderView();toast('Device inventory updated.');}

    else if(action==='ai-explain')await runExplanation(f);

    else if(action==='ai-report')await runPeriodReport(f);

    else if(action==='password-reset'||action==='password-change'){const credentials=passwordFields(data,action==='password-change');await send({type:action==='password-reset'?'RESET_PASSWORD':'CHANGE_PASSWORD',...credentials});f.reset();state=await send({type:'STATE'});authMode='login';authUsername=credentials.username??authUsername;await renderAuth();toast(translate('Password updated. Sign in with your new password and a fresh authenticator code.'));}

    else if(action==='login'){authUsername=data.username.trim();try{await send({type:'LOGIN',username:data.username,password:data.password});}catch(error){if(error.status===401)error.message=LOGIN_HELP;throw error;}f.reset();state=await send({type:'STATE'});await renderAuth();}

    else if(action==='verify'){await send({type:'VERIFY',code:data.code});f.reset();state=await send({type:'STATE'});view=location.hash.slice(1)||'';await renderView();}

    else if(action==='register'){if(data.password!==data.confirm)throw new Error('Passwords must match.');const r=await send({type:'REGISTER',username:data.username,password:data.password});f.reset();manualSecret=r.secret;qr=r.image;state=await send({type:'STATE'});await renderAuth();}

    else if(action==='register-verify'){await send({type:'REGISTER_VERIFY',code:data.code,role:data.role});f.reset();manualSecret='';qr='';state=await send({type:'STATE'});await renderAuth();}

    else if(action==='preferences'){setPreferences(await savePreferences({...getPreferences(),language:data.language,timeZone:data.timeZone,theme:data.theme,animations:data.animations==='on',tableSize:data.tableSize??getPreferences().tableSize}));await renderView();toast(translate('Preferences saved.'));}

    else if(action==='access-request'){const target=privateTarget(data.target,true);const permission=await api('access/check','POST',{target});if(permission.allowed){await renderView();toast(translate('This URL is already approved. No new request is needed.'));}else{await commit('access/requests',{target,reason:data.reason});toast(translate('Access request sent. The website remains blocked until approval.'));}}

    else if(action==='access-review'){if(!data.confirmed)throw new Error('Confirm you have reviewed the destination and the business need.');const row=pageData.rows.find(r=>r.id===data.request_id);if(!row)throw new Error('Refresh the request list first.');try{await commit('access/requests/'+row.id+'/review',accessReviewBody(row,data));}catch(error){if(error.status===403&&row.can_review!==true&&['head_administrator','administrator'].includes(state.profile?.role))throw new Error('The running API still requires a higher-role reviewer for this request. Your decision was not saved. The website approval policy must be updated on the API before administrator self-review works.');throw error;}}

    else if(action==='access-revoke')await commit('access/whitelist/'+data.entry_id+'/revoke',{reason:data.reason});

    else if(action==='inventory-remove'){const row=pageData.rows.find(r=>r.id===data.record_id);if(!row||!['devices','extensions'].includes(data.kind))throw new Error('Refresh inventory before removing this record.');const ownDevice=data.kind==='devices'&&row.id===state.profile?.inventory?.device_id;await api('inventory/'+data.kind+'/'+row.id+'/'+(data.restore==='yes'?'restore':'remove'),'POST',{expected_revision:row.inventory_revision??1,confirmed:data.confirmed==='on',reason:data.reason});if(ownDevice){state=await send({type:'STATE'});view='account';}await renderView();toast(data.restore==='yes'?'Inventory entry restored.':'Removed from inventory. Security history was preserved.');}
    else if(action==='extension-control'){const row=pageData.rows.find(r=>r.id===data.extension_id);if(!row)throw new Error('Refresh extension inventory first.');await api('inventory/extensions/'+row.id+'/control','POST',{desired:data.desired,expected_revision:row.control?.revision??0,confirmed:data.confirmed==='on',reason:data.reason});if(row.device_id===state.profile.inventory?.device_id)await send({type:'APPLY_EXTENSION_CONTROLS'});await renderView();toast('Extension action saved. Check its control status.');}
    else if(action==='qr-decode'){qrLink=null;scanResult=null;qrLink=await decodeQrImage(f.querySelector('[name="qrImage"]').files[0]);await renderView();if(popup)document.querySelector('#popup-qr').hidden=false;}
    else if(action==='qr-scan'){if(!qrLink)throw new Error('Read and review a QR destination first.');scanResult=await send({type:'SCAN_URL',target:qrLink.target,includePath:!!data.includePath});await renderView();if(popup)document.querySelector('#popup-qr').hidden=false;}
    else if(action==='url-scan'){scanResult=await send({type:'SCAN_URL',target:data.target,includePath:!!data.includePath});await renderView();}

    else if(action==='file-scan'){const file=f.querySelector('[name="file"]').files[0];if(file&&data.sha256.trim())throw new Error('Choose either a file or a pasted hash for this check.');filenameSignal=file?inspectFilename(file.name):null;const digest=file?await hashFile(file):validDigest(data.sha256);const actorHash=await hashFile(new Blob([state.profile.username]));scanResult=await api('admin/downloads/scan','POST',{device_id:'user-'+actorHash.slice(0,32),device_name:'ExtSecure browser checks',extension_key:'extsecure-browser',extension_name:'ExtSecure',extension_version:VERSION,sha256:digest});scanResult.local_filename_signal=filenameSignal;f.reset();await renderView();}

    else if(action==='alert-status'){const row=pageData.rows.find(r=>r.id===selected);await commit('alerts/'+selected+'/status',{status:data.status,expected_status:row.status,reason:data.reason});}

    else if(action==='override-create'){if(!data.expires_at)throw new Error('Set an expiry for the exception.');const expires_at=data.expires_at+':00Z';if(Date.parse(expires_at)<=Date.now())throw new Error('Choose a future expiry in UTC.');await commit('overrides',{kind:data.kind,target:data.target,reason:data.reason,expires_at});}

    else if(action==='override-deactivate'){if(!data.confirmed)throw new Error('Confirm deactivation first.');await commit('overrides/'+selected+'/deactivate');}

    else if(action==='account-review'){if(data.decision==='approve'&&!data.confirmed)throw new Error('Confirm identity and access authorization before approving.');const body={role:data.role,reason:data.reason,...(data.decision==='approve'&&can('account-validity')?accountValidityBody(data):{})};await commit('admin/registrations/'+encodeURIComponent(data.username)+'/'+data.decision,body);}

    else if(action==='account-role'){const body=accountAccessBody(data);await commit('admin/accounts/'+encodeURIComponent(data.username)+'/'+data.operation,body);}

    else if(action==='account-validity'){await commit('admin/accounts/'+encodeURIComponent(data.username)+'/validity',accountValidityChangeBody(data));}

    else if(action==='block-release'||action==='block-reactivate'){const row=pageData.rows.find(r=>r.id===data.block_id);if(!row)throw new Error('Refresh the threat blocklist.');await commit('threat-blocks/'+row.id+(action==='block-release'?'/release':'/reactivate'),{reason:data.reason,confirmed:data.confirmed==='on',expected_revision:row.revision});}
    else if(action==='case-create')await commit('cases',{scan_id:data.scan_id,title:data.title,assignee:data.assignee});

    else if(action==='case-safety')await commit('cases/'+selected+'/safety',incidentActionBody(action,data,pageData.row));
    else if(action==='case-block-device')await commit('cases/'+selected+'/block-device',incidentActionBody(action,data,pageData.row));
    else if(action==='case-remove'){await api('cases/'+selected+'/remove','POST',incidentActionBody(action,data,pageData.row));selected='';await renderView();toast('Incident removed. Scan evidence and threat blocks remain.');}
    else if(action==='feedback-submit'){await api('feedback','POST',feedbackCreateBody(data));if(popup){f.innerHTML=notice('Feedback submitted. Track the administrator decision in Dashboard → User feedback.');}else{await navigate('feedback');}toast('Feedback sent for administrator review.');}
    else if(action==='feedback-review')await commit('feedback/'+selected+'/review',feedbackReviewBody(data,pageData.row));
    else if(action==='suggestion-submit'){const result=await api('suggestions','POST',suggestionCreateBody(data));suggestionOffset=0;suggestionStatus='';selected=result.id;await renderView();toast('Suggestion submitted. You can follow its status here.');}
    else if(action==='suggestion-review')await commit('suggestions/'+selected+'/review',suggestionReviewBody(data,pageData.row));
    else if(action==='case-note')await commit('cases/'+selected+'/notes',{body:data.body});

    else if(action==='case-status')await commit('cases/'+selected+'/status',{status:data.status,assignee:data.assignee,reason:data.reason,expected_revision:pageData.row.revision});




    else if(action==='privacy-save')await commit('privacy',{expected_revision:pageData.rules.revision,collection_purpose:data.collection_purpose,retention_days:Number(data.retention_days),show_hostnames:!!data.show_hostnames,reason:data.reason});

    else if(action==='retention-apply'){if(!data.confirmed)throw new Error('Review the preview and confirm permanent deletion first.');await commit('privacy/retention-apply',{expected_revision:pageData.preview.revision,confirm:true});}

    else if(action==='evaluation-run'){let scenarios;try{scenarios=JSON.parse(data.scenarios);}catch{throw new Error('Enter valid JSON for the labelled scenarios.');}await commit('evaluations',{dataset_version:data.dataset_version,scenarios});}

    else if(action==='usability-create')await commit('usability',{task:data.task,category:data.category,outcome:data.outcome,observation:data.observation});

    else if(action==='usability-status'){const row=pageData.rows.find(r=>r.id===selected);await commit('usability/'+selected+'/status',{status:data.status,verification:data.verification,expected_revision:row.revision});}

    else throw new Error('This action is not supported.');

  },submit);

  data.password='';data.current_password='';data.new_password='';data.confirm='';data.code='';

});

app.addEventListener('toggle',event=>{if(event.target.classList.contains('monthly-workspace'))monthlyOpen=event.target.open;},true);

app.addEventListener('change',event=>{
 if(['account_validity','decision'].includes(event.target.name))updateAccountValidity(event.target.form);
 if(event.target.hasAttribute?.('data-account-request'))resetAccountValidity(event.target.form);
 if(event.target.name==='username'&&event.target.form?.dataset.form==='account-validity'){
  const form=event.target.form;resetAccountValidity(form);
  const confirmed=form.querySelector('[name="confirmed"]'),reason=form.querySelector('[name="reason"]');
  if(confirmed)confirmed.checked=false;if(reason)reason.value='';
 }
 if(['chart_days','chart_kind','chart_severity'].includes(event.target.name)&&pageData.chartSource&&['history','myhistory'].includes(view)){updateScanCharts();return;}

 if(event.target.name==='animations'){
  const control=event.target,previous=getPreferences(),next={...previous,animations:control.checked};
  setPreferences(next);control.disabled=true;
  void savePreferences(next).then(saved=>{setPreferences(saved);toast(translate(saved.animations?'Animations enabled.':'Animations disabled.'));}).catch(error=>{setPreferences(previous);control.checked=previous.animations;toast(error.message,true);}).finally(()=>{control.disabled=false;});
  return;
 }

 if(['username','role','operation'].includes(event.target.name)&&event.target.form?.dataset.form==='account-role')resetAccountAccessReview(event.target.form);
 if(event.target.name==='suggestion_status'){if(busy||loading)return;suggestionStatus=event.target.value;suggestionOffset=0;selected='';void renderView();return;}
 if(event.target.name==='feedback_status'){feedbackStatus=event.target.value;feedbackOffset=0;selected='';void renderView();return;}
 if(event.target.name==='extension_removed'){if(busy||loading)return;extensionRemoved=event.target.checked;void renderView();return;}
 if(event.target.name==='qrImage'){qrLink=null;scanResult=null;const review=app.querySelector('[data-form="qr-scan"]');if(review)review.closest('.stack').remove();}
 if(event.target.name==='file'){const signal=inspectFilename(event.target.files?.[0]?.name);const warning=event.target.form?.querySelector('[data-filename-warning]');if(warning){warning.hidden=!signal.warning;warning.innerHTML=filenameWarning(signal);}return;}

 if(event.target.hasAttribute('data-table-size')){
  if(busy||loading){event.target.value=getPreferences().tableSize;toast(translate('Wait for the current action to finish.'),true);return;}
  const size=event.target.value;
  void mutation(async()=>{try{applyTableSize(await saveTableSize(size));toast(translate('Table size saved.'));}finally{for(const input of app.querySelectorAll('[data-table-size]'))input.value=getPreferences().tableSize;}});
  return;
 }
 if(event.target.hasAttribute?.('data-account-request'))updateAccountReview(event.target.form,state.profile,pageData.requests??[]);if(event.target.name==='request_id')resetDestinationReview(event.target.form);if(event.target.name==='decision'&&event.target.form?.dataset.form==='access-review')updateAccessDecision(event.target.form);if(event.target.name==='device_filter'){if(busy||loading)return;deviceFilter=event.target.value;renderView();return;}changePeriodInput(event);if((busy||loading)&&(event.target.hasAttribute('data-select-record')||event.target.id==='report-period')){event.target.value=event.target.id==='report-period'?period:selected;toast(translate('Wait for the current action to finish.'),true);return;}if(event.target.hasAttribute('data-select-record')){selected=event.target.value;renderView();}if(event.target.id==='report-period'){try{reportPeriod(event.target.value);period=event.target.value;renderView();}catch(error){toast(error.message,true);event.target.value=period;}}});

app.addEventListener('input',event=>{clearFormValidation(event.target);if(event.target.id==='nav-filter')filterConsoleNavigation(app.querySelector('#console-nav'),event.target.value,translate);if(event.target.id==='filter'&&pageData.chartSource&&['history','myhistory'].includes(view)){updateScanCharts();return;}if(event.target.id==='filter'){const result=filterRecords(document.querySelector('#records-table'),event.target.value),count=document.querySelector('#filter-count'),empty=document.querySelector('#filter-empty');if(count)count.textContent=number(result.visible)+' / '+number(result.total)+' '+translate('matching records');if(empty)empty.hidden=result.visible>0;}if(event.target.name==='target'||event.target.name==='includePath'){const f=event.target.closest('form'),label=f?.querySelector('#clean-target');if(label)try{label.textContent='Will check: '+privateTarget(f.elements.target.value,f.elements.includePath.checked);}catch{label.textContent='';}}});

function download(data,name){const blob=new Blob([JSON.stringify(data,null,2)],{type:'application/json'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}

window.addEventListener('hashchange',()=>{const key=location.hash.slice(1);if(state.profile&&!popup)navigate(key);});

observeLocalization();
observeTableSize(applyTableSize);
installFormValidation(app);

try{const preferences=await send({type:'PREFERENCES'});setPreferences({...preferences,tableSize:await loadTableSize(preferences.tableSize)});state=await send({type:'STATE'});view=location.hash.slice(1);await renderView();}catch(error){app.innerHTML=previewNotice+`<main id="main" class="page stack recovery-page">${brand()}<h1>Reconnect to your workspace</h1>${error.code==='EXTENSION_UPDATE_REQUIRED'?recoveryContent(error):notice(error.message,'error')+connectionPanel(connectionStatus,connectionResult)+btn('Try again','refresh','primary')}</main>`;}



function workflowActions(){const actions=[...(can('scan')?[['File check','go-files','file']]:[]),['Website access','go-access','lock'],['Reports','go-reports','chart']];return `<section class="workflow-actions" aria-label="Quick actions">${actions.map(([title,action,symbol])=>`<button class="workflow-card" data-action="${action}"><span class="workflow-icon">${icon(symbol)}</span><span><strong>${esc(title)}</strong></span></button>`).join('')}</section>`;}

// Refresh connection states without discarding an operator's in-progress form.
app.addEventListener('input',event=>{if(event.target.closest?.('form'))event.target.closest('form').dataset.dirty='true';});
const presenceRefresh=setInterval(()=>{
 liveUpdates.flush();
 if(!safeToRefresh()||(!liveViews.has(view)&&!['devices','extensions'].includes(view))||(liveLabel.startsWith('Live')&&liveViews.has(view)&&!quietRetry))return;
 void refreshLiveData();
},15000);
presenceRefresh.unref?.();
