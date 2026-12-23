// Patch authorised, already-escaped renderer output without rebuilding the shell.
export const QUIET_PATHS=Object.freeze({
 overview:['overview'],alerts:['alerts'],findings:['findings'],history:['scans'],
 myhistory:['my/scans'],accounts:['admin/registrations','admin/accounts'],
 access:['access/requests','access/whitelist'],devices:['devices'],extensions:['devices','extensions']
});
export function sameAccess(a,b){
 return !!a&&!!b&&a.username===b.username&&a.role===b.role&&JSON.stringify(a.views)===JSON.stringify(b.views);
}
export function refreshStamp(view,sequence,selected,device,username){return JSON.stringify([view,sequence,selected,device,username]);}
export async function readQuietSnapshot(view,{readState,read,readHealth}){
 const paths=QUIET_PATHS[view];if(!paths)throw new Error('Unsupported background view');
 const [state,entries,health]=await Promise.all([
  readState(),Promise.all(paths.map(async path=>[path,await read(path)])),
  view==='access'?readHealth():Promise.resolve(null)
 ]);
 return {state,reads:new Map(entries),health,fingerprint:JSON.stringify([state.profile,entries,health])};
}
function key(node){
 if(node.nodeType!==1)return null;
 if(node.id)return 'id:'+node.id;
 if(node.hasAttribute('data-live-key'))return 'record:'+node.getAttribute('data-live-key');
 if(node.matches('form[data-form]'))return 'form:'+node.dataset.form;
 if(node.matches('input[name],select[name],textarea[name]'))return node.localName+':'+node.name;
 if(node.localName==='option')return 'option:'+node.value;
 if(node.localName==='section'){
  const heading=node.querySelector('h2,h3');if(heading)return 'section:'+heading.textContent.trim();
 }
 if(node.localName==='details')return 'details:'+(node.querySelector('summary')?.textContent.trim()??'');
 return null;
}
function compatible(a,b){return a&&a.nodeType===b.nodeType&&a.nodeName===b.nodeName;}
function controlState(node){
 if(!node.matches('input,textarea,select'))return null;
 return {value:node.value,checked:node.checked,selectionStart:node.selectionStart,
  selectionEnd:node.selectionEnd,selectionDirection:node.selectionDirection,
  values:node.localName==='select'?[...node.selectedOptions].map(x=>x.value):null};
}
function restoreControl(node,saved){
 if(!saved)return;
 if(node.localName==='select'){
  if(node.multiple){for(const option of node.options)option.selected=saved.values.includes(option.value);}
  else if([...node.options].some(option=>option.value===saved.value))node.value=saved.value;
 }else if(node.type!=='file'){
  if(node.value!==saved.value)node.value=saved.value;
  if(node.localName==='input'&&['checkbox','radio'].includes(node.type))node.checked=saved.checked;
  if(saved.selectionStart!==null&&saved.selectionStart!==undefined)node.setSelectionRange?.(saved.selectionStart,saved.selectionEnd,saved.selectionDirection);
 }
}
function syncNode(current,wanted,stats){
 if(current.isEqualNode(wanted))return;
 if(current.nodeType!==1){if(current.nodeValue!==wanted.nodeValue){current.nodeValue=wanted.nodeValue;stats.changes++;}return;}
 const saved=controlState(current),open=current.localName==='details'?current.open:null;
 for(const attr of [...current.attributes]){
  if(attr.name==='open'&&open!==null)continue;
  if(!wanted.hasAttribute(attr.name)){current.removeAttribute(attr.name);stats.changes++;}
 }
 for(const attr of [...wanted.attributes]){
  if(attr.name==='open'&&open!==null)continue;
  if(current.getAttribute(attr.name)!==attr.value){current.setAttribute(attr.name,attr.value);stats.changes++;}
 }
 syncChildren(current,wanted,stats);
 if(open!==null)current.open=open;
 restoreControl(current,saved);
}
function syncChildren(parent,wanted,stats){
 const keyed=new Map([...parent.childNodes].filter(n=>key(n)).map(n=>[key(n),n]));
 let cursor=parent.firstChild;
 for(const target of [...wanted.childNodes]){
  const id=key(target);let match=id?keyed.get(id):null;
  if(!id){
   for(let candidate=cursor;candidate;candidate=candidate.nextSibling){
    if(!key(candidate)&&compatible(candidate,target)){match=candidate;break;}
   }
  }
  if(!compatible(match,target))match=null;
  if(!match){match=target.cloneNode(true);parent.insertBefore(match,cursor);stats.changes++;}
  else{if(match!==cursor){parent.insertBefore(match,cursor);stats.changes++;}syncNode(match,target,stats);}
  if(id)keyed.delete(id);cursor=match.nextSibling;
 }
 while(cursor){const next=cursor.nextSibling;cursor.remove();stats.changes++;cursor=next;}
}
export function patchQuietContent(root,html,{prepare}={}){
 if(!root)return {applied:false,changes:0};
 const doc=root.ownerDocument,win=doc.defaultView,template=doc.createElement('template');
 template.innerHTML=html;prepare?.(template.content);
 const active=doc.activeElement;
 // Defer rather than remove the record or form that currently owns keyboard focus.
 if(root.contains(active)){
  const owner=active.closest('[data-live-key],form[data-form],section');
  if(owner&&key(owner)&&![...template.content.querySelectorAll('[data-live-key],form[data-form],section')].some(n=>key(n)===key(owner)))return {applied:false,changes:0};
 }
 const scrollers=[root,...root.querySelectorAll('*')].filter(n=>n.scrollTop||n.scrollLeft).map(n=>[n,n.scrollTop,n.scrollLeft]);
 const left=win.scrollX,top=win.scrollY;
 const anchor=top>0?[...root.querySelectorAll('[data-live-key]')].find(n=>{const r=n.getBoundingClientRect();return r.width&&r.top>=0&&r.top<win.innerHeight;}):null;
 const anchorTop=anchor?.getBoundingClientRect().top;
 const stats={applied:true,changes:0};syncChildren(root,template.content,stats);
 if(stats.changes){
  for(const [node,y,x]of scrollers)if(node.isConnected){node.scrollTop=y;node.scrollLeft=x;}
  const delta=anchor?.isConnected?anchor.getBoundingClientRect().top-anchorTop:0;
  if(win.scrollX!==left||win.scrollY!==top+delta)win.scrollTo({left,top:top+delta,behavior:'instant'});
 }
 return stats;
}
