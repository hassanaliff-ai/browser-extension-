// Live invalidation only. Records are fetched through the existing authorised API.
export function createLiveUpdates({ticket,onChange,onStatus,onDenied,WebSocketClass=globalThis.WebSocket,
 setTimer=setTimeout,clearTimer=clearTimeout,canRefresh=()=>true}) {
 let socket=null,timer=null,authTimer=null,active=false,generation=0,attempt=0,pending=false;
 const status=value=>onStatus?.(value);
 function flush(){if(active&&pending&&canRefresh()){pending=false;status('Live updates');onChange();}}
 function dispose(){pending=false;clearTimer(authTimer);if(socket){socket.onclose=null;socket.close();socket=null;}}
 function retry(g){
  if(!active||g!==generation)return;
  status('Periodic updates');
  clearTimer(timer);timer=setTimer(()=>void connect(g),Math.min(60000,1000*2**Math.min(attempt++,6)));
 }
 async function connect(g){
  try{
   const result=await ticket();
   if(!active||g!==generation)return;
   const url=new URL(result.url);
   if(url.protocol!=='wss:'||url.search||url.hash)throw new Error('Invalid live endpoint');
   const ws=new WebSocketClass(url.href);socket=ws;
   authTimer=setTimer(()=>{if(socket===ws){dispose();retry(g);}},10000);
   ws.onopen=()=>{if(active&&g===generation)ws.send(JSON.stringify({ticket:result.ticket}));};
   ws.onmessage=event=>{
    if(!active||g!==generation||socket!==ws)return;
    try{
     if(typeof event.data!=='string'||event.data.length>1024)throw new Error();
     const message=JSON.parse(event.data);
     clearTimer(authTimer);authTimer=setTimer(()=>{if(socket===ws){dispose();retry(g);}},25000);
     if(message.type==='ready'&&message.protocol===1){attempt=0;pending=true;status('Live updates waiting');flush();}
     else if(message.type==='changed'){pending=true;status('Live updates waiting');flush();}
     else if(message.type!=='heartbeat'){dispose();retry(g);}
    }catch{dispose();retry(g);}
   };
   ws.onclose=event=>{pending=false;clearTimer(authTimer);if(socket===ws)socket=null;if(event.code===1008)onDenied?.();retry(g);};
   ws.onerror=()=>ws.close();
  }catch{retry(g);}
 }
 return {start(){if(active)return;active=true;attempt=0;generation++;status('Connecting live updates');void connect(generation);},
  stop(){active=false;generation++;pending=false;clearTimer(timer);dispose();status('Periodic updates');},flush};
}
