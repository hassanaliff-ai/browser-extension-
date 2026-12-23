import {formatDate} from './locale.js';
let timer;
export function updateLiveClock(root,now=Date.now()){
 const timestamp=new Date(now).toISOString();
 for(const clock of root.querySelectorAll?.('[data-live-clock]')??[]){
  clock.dateTime=timestamp;
  clock.textContent=formatDate(timestamp);
 }
}
export function installLiveClock(root){
 if(timer)clearInterval(timer);
 updateLiveClock(root);
 timer=setInterval(()=>updateLiveClock(root),1000);
 timer?.unref?.();
}
