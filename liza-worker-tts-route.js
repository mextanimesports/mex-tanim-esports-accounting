// Sec-MS-GEC v2 token (CS64 + SHA256) JS port, validated vs edge-tts python
const TOKEN='6A5AA1D4EAFF4E9FB37E23D68491D6F4';
const INIT=[0x6A09E667,0xBB67AE85,0x3C6EF372,0xA54FF53A,0x510E527F,0x9B05688C,0x1F83D9AB,0x5BE0CD19];
const STATE=[0xFD9FBEA2,0x91243CE7,0xBE499094,0xCD2E1E0A,0x6C006F49,0x04BD35AB,0xFEB0A7E4,0x03EFFBD2];
const SCHED=[0xEB24BF9E,0x1558691F,0xA0C09EE2,0x0CFA32BA,0xA622EE8C,0xD1DD9491,0xC0DD25A0,0xF9E70AB6,0xF0C31573,0x7058CE4E,0x7188E606,0x00E5AB33,0xD258B060,0x72766564];
const K=[0x428A2F98,0x71374491,0xB5C0FBCF,0xE9B5DBA5,0x3956C25B,0x59F111F1,0x923F82A4,0xAB1C5ED5,0xD807AA98,0x12835B01,0x243185BE,0x550C7DC3,0x72BE5D74,0x80DEB1FE,0x9BDC06A7,0xC19BF174,0xE49B69C1,0xEFBE4786,0x0FC19DC6,0x240CA1CC,0x2DE92C6F,0x4A7484AA,0x5CB0A9DC,0x76F988DA,0x983E5152,0xA831C66D,0xB00327C8,0xBF597FC7,0xC6E00BF3,0xD5A79147,0x06CA6351,0x14292967,0x27B70A85,0x2E1B2138,0x4D2C6DFC,0x53380D13,0x650A7354,0x766A0ABB,0x81C2C92E,0x92722C85,0xA2BFE8A1,0xA81A664B,0xC24B8B70,0xC76C51A3,0xD192E819,0xD6990624,0xF40E3585,0x106AA070,0x19A4C116,0x1E376C08,0x2748774C,0x34B0BCB5,0x391C0CB3,0x4ED8AA4A,0x5B9CCA4F,0x682E6FF3,0x748F82EE,0x78A5636F,0x84C87814,0x8CC70208,0x90BEFFFA,0xA4506CEB,0xBEF9A3F7,0xC67178F2];
const KB=K.slice();KB[14]=0xC9DC06A7;
const COEF=[[0xE82E91B1,0xB32700D0],[0x44DE24C6,0x88DFF51D],[0x3BEB65BC,0x29514038],[0xC89C5933,0xB328CBDF],[0x8D1EC211,0xD405B4D5],[0x314EF5D5,0x26E55F3C],[0xE92491B1,0x607801C6],[0xF0A5B9D5,0x82B2C1FB],[0x06064CF3,0xFA51A3DA],[0xDA79FA60,0x207CC464],[0xBED20560,0x3C3C74F3],[0x89F9C9F8,0xD2D14B61],[0x35FA38C6,0xBB04A2C1],[0xCB49E3C6,0xC5626167]];
const u=x=>x>>>0, rol16=v=>u((v<<16)|(v>>>16)), rotr=(v,n)=>u((v>>>n)|(v<<(32-n)));
const s0=v=>u(rotr(v,7)^rotr(v,18)^(v>>>3)), s1=v=>u(rotr(v,17)^rotr(v,19)^(v>>>10));
function expand(words,first){for(let i=first;i<64;i++){words.push(u(s1(words[i-2])+words[i-7]+s0(words[i-15])+words[i-16]))}}
function rounds(state,words,first=0){let[a,b,c,d,e,f,g,h]=state;const cons=first===14?KB:K;
 for(let i=first;i<64;i++){const t1=u(h+(rotr(e,6)^rotr(e,11)^rotr(e,25))+(g^(e&(f^g)))+cons[i]+words[i]);
  const t2=u((rotr(a,2)^rotr(a,13)^rotr(a,22))+((a&b)|(c&(a|b))));
  h=g;g=f;f=e;e=u(d+t1);d=c;c=b;b=a;a=u(t1+t2)}return[a,b,c,d,e,f,g,h]}
function shaInit(data){const words=new Array(14).fill(0);
 words.push((data[0]<<16)|(data[1]<<8)|data[2]);
 words.push(u((data[3]<<24)|(data[4]<<16)|(data[5]<<8)|data[6]));
 for(let i=16;i<30;i++){let v=SCHED[i-16];
  if(i-2>=14)v+=i===16?(s1(words[i-2])^0x000B92C0):s1(words[i-2]);
  if(i-7>=14)v+=words[i-7];
  if(i-15>=14)v+=i===29?(s0(words[i-15])^0x059C0B80):s0(words[i-15]);
  words.push(u(v))}
 words.push(u(s1(words[28])+words[23]+s0(words[15])+words[14]+0xC9DC06A7-K[14]));
 expand(words,31);const w=rounds(STATE,words,14);return INIT.map((x,i)=>u(x+w[i]))}
function shaDigest(data){const length=57+data.length;const rest=data.slice(7);
 const padLen=(55-length)%64<0?(55-length)%64+64:(55-length)%64;
 const padded=new Uint8Array(rest.length+1+padLen+8);padded.set(rest);padded[rest.length]=0x80;
 const bits=length*8;const dv=new DataView(padded.buffer);dv.setUint32(padded.length-4,bits>>>0);dv.setUint32(padded.length-8,Math.floor(bits/4294967296));
 let state=shaInit(data.slice(0,7));
 for(let off=0;off<padded.length;off+=64){const words=[];for(let i=0;i<16;i++)words.push(dv.getUint32(off+i*4));
  expand(words,16);const w=rounds(state,words);state=state.map((x,i)=>u(x+w[i]))}
 const out=new Uint8Array(32);const odv=new DataView(out.buffer);state.forEach((x,i)=>odv.setUint32(i*4,x));return out}
function cs64(data,digest){const dv=new DataView(digest.buffer,digest.byteOffset);
 let keyA=u(dv.getUint32(0,true)|1),keyB=u(dv.getUint32(4,true)|1);
 const factors=[Math.imul(keyA,0x82893933)>>>0,Math.imul(keyB,0x82893933)>>>0];
 const terms=COEF.map((c,i)=>Math.imul(c[0],factors[i%2])>>>0),offsets=COEF.map(c=>c[1]);
 const src=new Uint8Array(data.length+1);src.set(data,1);
 const paddedLen=Math.ceil(src.length/4)*4;const words=[];
 for(let i=0;i<paddedLen;i+=4)words.push(u((src[i]||0)|((src[i+1]||0)<<8)|((src[i+2]||0)<<16)|((src[i+3]||0)<<24)));
 if(words.length%2)words.push(0);
 words.forEach((word,index)=>{let term=Math.imul(word,index%2===0?keyA:keyB);
  let offset=Math.imul(rol16(word),index%2===0?0xEF0569FB:0xC31713DB);
  if(index===0){term=u(term+Math.imul(0xF2F90B1A,factors[0]));offset=u(offset+0x0B1A0000)}
  terms.push(term>>>0);offsets.push(offset>>>0)});
 let swapAcc=0,swapLast=0,state=0,acc=0;
 for(let i=0;i<terms.length;i+=2){const x=terms[i],y=terms[i+1];
  let t=rol16(u(offsets[i]+x)),q=Math.imul(t,0x76F50F34)>>>0;
  swapAcc=u(swapAcc+u(Math.imul(rol16(q),0xC3EFEA97)+q));
  t=rol16(u(offsets[i+1]+y));q=Math.imul(t,0x1881CE3C)>>>0;
  swapLast=u(Math.imul(rol16(q),0x35BD1EC9)+q);swapAcc=u(swapAcc+swapLast);
  state=Math.imul(state,keyA);state=u(state+x);
  state=Math.imul(rol16(state),0xCF98B111)>>>0;state=Math.imul(rol16(state),0x87085B9F)>>>0;
  state=Math.imul(rol16(state),0x12CEB96D)>>>0;state=Math.imul(rol16(state),0x257E1D83)>>>0;
  acc=u(acc+state);
  t=u(Math.imul(state,keyB)+y);t=Math.imul(rol16(t),0xA27416F5)>>>0;t=Math.imul(rol16(t),0xD38396FF)>>>0;
  state=Math.imul(rol16(Math.imul(rol16(t),0x7C932B89)>>>0),0xBFA49F69)>>>0;acc=u(acc+state)}
 return[u(swapLast^state),u(swapAcc^acc)]}
const hex=bytes=>[...bytes].map(b=>b.toString(16).padStart(2,'0')).join('').toUpperCase();
function secMsGec(unixSec){let ticks=(unixSec??Date.now()/1000)+11644473600;ticks-=ticks%300;ticks*=1e7;
 const data=new TextEncoder().encode(Math.floor(ticks).toString()+TOKEN);
 const digest=shaDigest(data);const c=cs64(data,digest);
 const cb=new Uint8Array(8);const dv=new DataView(cb.buffer);dv.setUint32(0,c[0],true);dv.setUint32(4,c[1],true);
 return hex(cb)+'-'+hex(digest)}


// POST /tts {text} -> Edge bn-BD-NabanitaNeural pitch +40Hz rate -18% MP3 (demo voice)
// Add to mex-tanim-ai Worker: if(url.pathname==='/tts') return handleTts(request);
// FIX 2026-12-27 "edge empty": Cloudflare Workers with compatibility date >= 2026-03-17
// deliver binary WebSocket frames as Blob by default (websocket_standard_binary_type).
// Old code did new Uint8Array(blob) -> length 0 for every audio frame -> total 0.
// Fix: ws.binaryType='arraybuffer' BEFORE ws.accept(), plus Blob/ArrayBuffer/string
// handling, listeners attached before send, sanitized diagnostics on failure, one retry.
function edgeTimestamp(){
 // edge-tts date_to_string(): "Sun Dec 27 2026 15:10:38 GMT+0000 (Coordinated Universal Time)"
 const d=new Date(),days=['Sun','Mon','Tue','Wed','Thu','Fri','Sat'],
 months=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'],
 p=n=>String(n).padStart(2,'0');
 return days[d.getUTCDay()]+' '+months[d.getUTCMonth()]+' '+p(d.getUTCDate())+' '+d.getUTCFullYear()+' '+
  p(d.getUTCHours())+':'+p(d.getUTCMinutes())+':'+p(d.getUTCSeconds())+' GMT+0000 (Coordinated Universal Time)';
}
async function edgeTtsOnce(text){
 const esc=text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g,'')
  .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
 const cid=crypto.randomUUID().replace(/-/g,'');
 const url='https://speech.platform.bing.com/consumer/speech/synthesize/readaloud/edge/v1?TrustedClientToken='+TOKEN+
  '&ConnectionId='+cid+'&Sec-MS-GEC='+secMsGec()+'&Sec-MS-GEC-Version=2-143.0.3650.75';
 const diag={upstreamStatus:0,textPaths:[],textSnippets:[],binaryFrames:0,binaryBytes:0,closeCode:null,closeReason:'',error:''};
 const resp=await fetch(url,{headers:{Upgrade:'websocket',
  'User-Agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0',
  Origin:'chrome-extension://jdiccldimpdaibmpdkjnbmckianbfold'}});
 diag.upstreamStatus=resp.status;
 const ws=resp.webSocket;
 if(!ws){diag.error='no websocket in upstream response';return{audio:null,diag}}
 try{ws.binaryType='arraybuffer'}catch(e){}
 const chunks=[];let total=0;const pending=[];
 const done=new Promise(resolve=>{
  let settled=false;const finish=()=>{if(!settled){settled=true;clearTimeout(to);resolve()}};
  const to=setTimeout(()=>{diag.error=diag.error||'edge timeout 20s';finish()},20000);
  ws.addEventListener('message',ev=>{
   if(typeof ev.data==='string'){
    const m=ev.data.match(/Path:([^\r\n]+)/);if(m)diag.textPaths.push(m[1].trim());
    if(diag.textSnippets.length<4)diag.textSnippets.push(
     ev.data.replace(/[0-9a-fA-F]{16,}/g,'<id>').slice(0,180));
    if(ev.data.includes('Path:turn.end'))finish();
   }else{
    diag.binaryFrames++;
    const p=(async()=>{
     let buf;
     if(ev.data instanceof ArrayBuffer)buf=new Uint8Array(ev.data);
     else if(ArrayBuffer.isView(ev.data))buf=new Uint8Array(ev.data.buffer,ev.data.byteOffset,ev.data.byteLength);
     else if(typeof Blob!=='undefined'&&ev.data instanceof Blob)buf=new Uint8Array(await ev.data.arrayBuffer());
     else if(typeof ev.data==='string')buf=new TextEncoder().encode(ev.data);
     else return;
     diag.binaryBytes+=buf.length;
     if(buf.length<2)return;
     const hl=(buf[0]<<8)|buf[1];
     if(2+hl>buf.length)return;
     const part=buf.slice(2+hl);
     if(part.length){chunks.push(part);total+=part.length}
    })().catch(e=>{diag.error=diag.error||('binary frame: '+(e&&e.message||e))});
    pending.push(p);
   }
  });
  ws.addEventListener('error',e=>{diag.error=diag.error||('ws error: '+((e&&e.message)||'unknown'));finish()});
  ws.addEventListener('close',ev=>{diag.closeCode=ev&&ev.code!=null?ev.code:null;
   diag.closeReason=String((ev&&ev.reason)||'').slice(0,120);finish()});
 });
 ws.accept();
 const ts=edgeTimestamp();
 ws.send('X-Timestamp:'+ts+'\r\nContent-Type:application/json; charset=utf-8\r\nPath:speech.config\r\n\r\n'+
  '{"context":{"synthesis":{"audio":{"metadataoptions":{"sentenceBoundaryEnabled":"false","wordBoundaryEnabled":"false"},"outputFormat":"audio-24khz-48kbitrate-mono-mp3"}}}}');
 const ssml="<speak version='1.0' xmlns='http://www.w3.org/2001/10/synthesis' xml:lang='bn-BD'>"+
  "<voice name='bn-BD-NabanitaNeural'><prosody pitch='+40Hz' rate='-18%' volume='+0%'>"+esc+
  '</prosody></voice></speak>';
 ws.send('X-RequestId:'+crypto.randomUUID().replace(/-/g,'')+
  '\r\nContent-Type:application/ssml+xml\r\nX-Timestamp:'+ts+'Z\r\nPath:ssml\r\n\r\n'+ssml);
 await done;
 await Promise.allSettled(pending);
 try{ws.close()}catch(e){}
 if(!total)return{audio:null,diag};
 const out=new Uint8Array(total);let off=0;
 for(const c of chunks){out.set(c,off);off+=c.length}
 return{audio:out,diag};
}
async function handleTts(request){
 const cors={'Access-Control-Allow-Origin':'https://mextanimesports.github.io',
  'Access-Control-Allow-Methods':'POST,OPTIONS','Access-Control-Allow-Headers':'Content-Type'};
 if(request.method==='OPTIONS')return new Response(null,{status:204,headers:cors});
 if(request.method!=='POST')return new Response('method',{status:405,headers:cors});
 let text='';try{text=String((await request.json()).text||'').slice(0,400).trim()}catch(e){}
 if(!text)return new Response(JSON.stringify({error:'text required'}),
  {status:400,headers:{...cors,'Content-Type':'application/json'}});
 let result=null;
 for(let attempt=1;attempt<=2;attempt++){
  try{result=await edgeTtsOnce(text)}catch(e){
   result={audio:null,diag:{error:String((e&&e.message)||e).slice(0,200)}}}
  if(result.audio)break;
 }
 if(!result||!result.audio)return new Response(
  JSON.stringify({error:'edge empty',diag:result?result.diag:null}),
  {status:502,headers:{...cors,'Content-Type':'application/json'}});
 return new Response(result.audio,
  {headers:{...cors,'Content-Type':'audio/mpeg','Cache-Control':'no-store'}});
}
