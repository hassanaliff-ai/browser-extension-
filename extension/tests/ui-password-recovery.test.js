import test from 'node:test';
import assert from 'node:assert/strict';
import {VERSION} from '../core.js';
const handlers={},calls=[],toast={};
const app={innerHTML:'',querySelector:()=>null,addEventListener:(name,handler)=>handlers[name]=handler};
globalThis.location={protocol:'chrome-extension:',hash:''};
globalThis.window={history:{replaceState(){}},addEventListener(){}};
globalThis.document={body:{classList:{contains:()=>false},querySelectorAll:()=>[]},documentElement:{},querySelector:s=>({'#app':app,'#main':{focus(){}},'#toast':toast}[s]),createTreeWalker:()=>({nextNode:()=>null})};
globalThis.NodeFilter={SHOW_TEXT:4};globalThis.MutationObserver=class{observe(){}};globalThis.setTimeout=()=>0;
globalThis.chrome={runtime:{id:'a'.repeat(32),sendMessage:async message=>{
 calls.push(message);
 if(message.type==='PREFERENCES')return {ok:true,data:{language:'en',timeZone:'UTC'}};
 if(message.type==='STATE')return {ok:true,data:{version:VERSION}};
 if(message.type==='RESET_PASSWORD')return {ok:true,data:{changed:true,sign_in_required:true}};
 throw new Error('Unexpected request '+message.type);
}}};
globalThis.FormData=class{constructor(form){this.form=form;}*[Symbol.iterator](){yield* Object.entries(this.form.values);}};
document.addEventListener=()=>{};app.querySelector??=()=>null;app.querySelectorAll??=()=>[];
await import('../ui.js');

test('Forgot password opens recovery from the real sign-in page and returns to the same account login',async()=>{
 assert.match(app.innerHTML,/Forgot password\?/);
 await handlers.click({target:{closest:()=>({dataset:{authMode:'recover'}})}});
 assert.match(app.innerHTML,/data-form="password-reset"/);
 assert.doesNotMatch(app.innerHTML,/data-form="register"/);
 const error={hidden:true,focus(){}},button={innerHTML:'Reset',isConnected:true,setAttribute(){},removeAttribute(){},closest:()=>form};
 const form={dataset:{form:'password-reset'},values:{username:'existing-user',new_password:'private password 123',confirm:'private password 123',code:'123456'},reset(){this.cleared=true;},querySelector:s=>s==='.form-error'?error:button};
 await handlers.submit({target:form,preventDefault(){}});
 assert.equal(error.hidden,true,error.textContent);assert.equal(form.cleared,true);
 assert.deepEqual(calls.find(c=>c.type==='RESET_PASSWORD'),{type:'RESET_PASSWORD',username:'existing-user',new_password:'private password 123',code:'123456'});
 assert.equal(calls.some(c=>c.type==='REGISTER'),false);
 assert.match(app.innerHTML,/data-form="login"/);assert.match(app.innerHTML,/value="existing-user"/);
 assert.doesNotMatch(app.innerHTML,/private password 123|123456/);
});
