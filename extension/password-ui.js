// Never persist form credentials or include them in user-facing errors.
export function passwordFields(data, changing=false){
 const password=String(data.new_password??''),confirm=String(data.confirm??''),code=String(data.code??'');
 if(password.length<12||password.length>128)throw new Error('Choose a password between 12 and 128 characters.');
 if(password!==confirm)throw new Error('Passwords must match.');
 if(!/^[0-9]{6}$/.test(code))throw new Error('Enter a fresh six-digit authenticator code.');
 if(changing){
  if(!data.current_password)throw new Error('Enter your current password.');
  if(password===data.current_password)throw new Error('Choose a different new password.');
  return {current_password:data.current_password,new_password:password,code};
 }
 const username=String(data.username??'').trim();
 if(!/^[a-z0-9][a-z0-9._-]{2,79}$/.test(username))throw new Error('Enter your existing username.');
 return {username,new_password:password,code};
}
function newPasswordFields(field){return field('New password','new_password','password','','required minlength="12" maxlength="128" autocomplete="new-password"')+field('Confirm new password','confirm','password','','required minlength="12" maxlength="128" autocomplete="new-password"')+field('Fresh authenticator code','code','password','','required inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code"');}
export function passwordRecoveryForm({field,form,notice,username=''}){
 return `<h1>Recover your account</h1><p class="muted">Reset your password using your existing authenticator. Your account, approval and saved records stay the same.</p>${notice('Use an unused authenticator code. If you also lost your authenticator, contact the head administrator; do not register another account.','warning')}${form('password-reset',field('Existing username','username','text',username,'required autocomplete="username" maxlength="80"')+newPasswordFields(field),'Reset password','primary full')}<p class="meta">Choose 12–128 characters. Resetting signs this account out on every device. Sign in again with your new password and the next authenticator code.</p>`;
}
export function passwordChangeForm({field,form,notice,details}){
 return `<section class="panel stack"><h2>Account security</h2>${details('Change your password',form('password-change',field('Current password','current_password','password','','required maxlength="512" autocomplete="current-password"')+newPasswordFields(field)+notice('This signs your account out on every device. Your authenticator, approval and security records are retained.'),'Update password'))}</section>`;
}
