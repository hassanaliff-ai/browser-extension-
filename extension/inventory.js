// Collect only the metadata needed for the enabled-extension inventory.
export function enabledExtensions(items) {
  const result=items.filter(item=>item.type==='extension'&&item.enabled===true).map(item=>({
    id:item.id,name:String(item.name).trim().slice(0,160),version:String(item.version).slice(0,40)
  }));
  if(result.length>500||result.some(item=>!/^[a-p]{32}$/.test(item.id)||!item.name||!item.version))
    throw new Error('Chrome returned an unsupported extension inventory.');
  return result;
}
export function platformName(os) {
  return {win:'Windows',mac:'macOS',linux:'Linux',cros:'ChromeOS',android:'Android',openbsd:'OpenBSD'}[os]??'Other';
}

// Installed inventory includes disabled extensions; permissions/descriptions stay private.
export function installedExtensions(items) {
  const result=items.filter(item=>item.type==='extension').map(item=>{
    const [identity]=enabledExtensions([{...item,enabled:true}]);
    return {...identity,enabled:item.enabled===true,may_disable:item.mayDisable!==false,may_enable:item.mayEnable!==false};
  });
  if(result.length>500)throw new Error('Chrome returned an unsupported extension inventory.');
  return result;
}

// Run from the actual button click. Chrome resolves an already-granted request
// without another prompt; cached server/UI state cannot prove browser consent.
export async function requestInventoryPermission(api=globalThis.chrome) {
  if(typeof api?.permissions?.request!=='function')
    throw new Error('Chrome inventory permission is unavailable. Reload ExtSecure and reopen its console.');
  if(!await api.permissions.request({permissions:['management']}))
    throw new Error('Chrome inventory permission was not granted. Your device remains connected. Click Connect Chrome extensions to try again.');
}

export async function inventoryManagement(api=globalThis.chrome) {
  if(typeof api?.permissions?.contains!=='function')
    throw new Error('Chrome inventory permission cannot be checked. Reload ExtSecure and reopen its console.');
  if(!await api.permissions.contains({permissions:['management']}))
    throw new Error('Chrome inventory access is not enabled. Click Connect Chrome extensions and allow the Chrome prompt.');
  if(typeof api.management?.getAll!=='function')
    throw new Error('Chrome allowed inventory access but its inventory API is unavailable. Click Restart ExtSecure, then reopen the extension and sign in. Your device and saved inventory are retained.');
  return api.management;
}

export async function readInstalledInventory(management) {
  if(typeof management?.getAll!=='function')
    throw new Error('Chrome inventory API is unavailable. Restart ExtSecure and reopen its console.');
  let items;
  try{items=await management.getAll();}
  catch{throw new Error('Chrome could not read the installed extensions. Retry inventory sync after reloading ExtSecure. Your saved inventory has not been replaced.');}
  if(!Array.isArray(items))
    throw new Error('Chrome returned an invalid inventory response. Your saved inventory has not been replaced. Reload ExtSecure and retry.');
  return installedExtensions(items);
}
