import {escapeHtml as esc} from './core.js';
import {translate} from './locale.js';

export function accountValidityFields({select,field}) {
 const zone=Intl.DateTimeFormat().resolvedOptions().timeZone;
 return select('Account validity','account_validity',[
  ['','Choose account validity'],['unlimited','Unlimited (no expiry)'],['until','Expire on a date and time']
 ],'','required')+`<div data-account-expiry hidden>${field('Account expiry date and time','account_expires_at','datetime-local','','disabled')}<p class="meta">${esc(translate('Time zone'))}: <bdi data-no-translate>${esc(zone)}</bdi></p></div>`;
}

export function updateAccountValidity(form) {
 if(!form||!['account-review','account-validity'].includes(form.dataset.form))return;
 const choice=form.querySelector('[name="account_validity"]'),expiry=form.querySelector('[name="account_expires_at"]');
 if(!choice||!expiry)return;
 const approving=form.dataset.form!=='account-review'||form.querySelector('[name="decision"]')?.value!=='reject';
 choice.disabled=!approving;choice.required=approving;
 const label=choice.closest('.field');if(label)label.hidden=!approving;
 const timed=approving&&choice.value==='until';
 const wrapper=expiry.closest('[data-account-expiry]');if(wrapper)wrapper.hidden=!timed;
 expiry.disabled=!timed;expiry.required=timed;
}

export function resetAccountValidity(form) {
 if(!form)return;
 const choice=form.querySelector('[name="account_validity"]'),expiry=form.querySelector('[name="account_expires_at"]');
 if(choice)choice.value='';if(expiry)expiry.value='';
 updateAccountValidity(form);
}

export function accountValidityBody(data,now=Date.now()) {
 if(data.account_validity==='unlimited')return {account_expires_at:null};
 if(data.account_validity!=='until')throw new Error('Choose account validity.');
 const value=data.account_expires_at??'';
 if(!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value))throw new Error('Choose an account expiry date and time.');
 const date=new Date(value),parts=[date.getFullYear(),date.getMonth()+1,date.getDate(),date.getHours(),date.getMinutes()];
 const expected=value.split(/[-T:]/).map(Number);
 if(!Number.isFinite(date.getTime())||date.getTime()<=now||parts.some((part,i)=>part!==expected[i]))throw new Error('Choose a valid future account expiry.');
 return {account_expires_at:date.toISOString()};
}

export function accountValidityChangeBody(data) {
 if(data.confirmed!==true&&data.confirmed!=='on')throw new Error('Confirm the account validity change.');
 const reason=String(data.reason??'').trim();
 if(reason.length<8||reason.length>500)throw new Error('Give a reason of 8 to 500 characters.');
 return {...accountValidityBody(data),confirmed:true,reason};
}

export function accountValidityText(account,formatDate,now=Date.now()) {
 if(account.account_expires_at==null)return translate('Unlimited (no expiry)');
 const at=Date.parse(account.account_expires_at);
 if(!Number.isFinite(at))return translate('Validity unavailable');
 return translate(at<=now?'Expired':'Expires')+': '+formatDate(account.account_expires_at);
}
