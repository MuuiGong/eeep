'use strict';
const buttons = [...document.querySelectorAll('[data-mode]')];
const ui = Object.fromEntries(['sig','scope','window','result','outcome'].map(id=>[id,document.getElementById(id)]));
const payload = fetch(new URL('assets/fixture.json',document.baseURI),{cache:'no-store',credentials:'same-origin',redirect:'error'}).then(async (r)=>{
 if(!r.ok)throw Error('Fixture not available.');
 return r.json();
});
const decode = new TextDecoder('utf-8',{fatal:true});
const encoder = new TextEncoder();
const unpack = (segment) => Uint8Array.from(atob(segment.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const get = (s) => JSON.parse(decode.decode(unpack(s)));
const render = (a,b,c,d,e) => {
 ui.sig.textContent=a; ui.scope.textContent=b; ui.window.textContent=c; ui.result.textContent=d; ui.outcome.textContent=e;
};
let latest=0;
async function choose(mode) {
 const generation=++latest;
 const display=(...args)=>{if(generation===latest)render(...args);};
 for (const button of buttons) button.setAttribute('aria-pressed',String(button.dataset.mode===mode));
 try {
  display('Checking…','—','—','Checking…','Verifying the signed fixture in this browser.');
  if(!window.isSecureContext || !globalThis.crypto?.subtle){
   return display('Unavailable','Not checked','Not checked','UNAVAILABLE','Use HTTPS or localhost to run the Web Crypto demo.');
  }
  const f=await payload;
  const [head,body,tag]=f.token.split('.');
  const header=get(head);
  if(header.alg!=='Ed25519'||header.typ!=='eeep-policy-v1+jws'||header.kid!=='fixture')throw Error('Unexpected policy format.');
  const key=await crypto.subtle.importKey('raw',unpack(f.publicKey),'Ed25519',false,['verify']);
  const sig=unpack(tag);
  if(mode==='tampered')sig[0]^=1;
  const ok=await crypto.subtle.verify('Ed25519',key,sig,encoder.encode(head+'.'+body));
  if(!ok)return display('Invalid','Not checked','Not checked','UNKNOWN','The signature does not verify. This policy cannot restrict a request.');
  const p=get(body);
  const expectedRef=mode==='wrong'?'AAAAAAAAAAAAAAAAAAAAAA':f.ref;
  if(p.iss!==f.issuer||p.aud!==f.audience||p.ref!==expectedRef||p.ver!==f.version)
   return display('Valid','Wrong exam reference','Not checked','UNKNOWN','A valid signature alone does not make this the rule for the requested exam.');
  const now=mode==='ended'?f.endClock:f.activeClock;
  if(now>=p.exp||now<p.nbf)
   return display('Valid','Matches this exam','Expired','INACTIVE','This policy no longer limits help. The assistant’s own rules still apply.');
  return display('Valid','Matches this exam','Active','NO_DIRECT_ANSWER','A participating assistant withholds direct answers to the covered exam.');
 }catch{
  return display('Unavailable','Not checked','Not checked','UNAVAILABLE','Check that the fixture is served over HTTPS and this browser supports Ed25519.');
 }
}
for (const button of buttons)button.addEventListener('click',()=>choose(button.dataset.mode));
choose('active');
