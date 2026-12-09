import {createPrivateKey,createPublicKey,sign as edsign,verify as edverify,createHash} from 'node:crypto';

export const POLICY='eeep-policy-v1+jws', ISSUE='eeep-issue-v1+jws', REPORT='eeep-report-v1+jws';
const types=new Map([
 [POLICY,'iss aud ref ver iat nbf exp rule'],
 [ISSUE,'iss aud ref session view_sha256 iat'],
 [REPORT,'iss aud ref issue_iss issue_sha256 media_sha256 session view_sha256 decision iat'],
]);
const key=s=>typeof s==='string'&&s.length>=1&&s.length<=64&&!/[^A-Za-z0-9_-]/.test(s);
const opaque=s=>typeof s==='string'&&s.length===22&&!/[^A-Za-z0-9_-]/.test(s);
const hash=s=>typeof s==='string'&&s.length===64&&!/[^a-f0-9]/.test(s);
const nat=x=>Number.isSafeInteger(x)&&x>=0;
const equalKeys=(o,s)=>o!==null&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join('|')===s.split(' ').sort().join('|')&&Object.keys(o).length===s.split(' ').length;
const compact=o=>'{'+Object.keys(o).sort().map(k=>JSON.stringify(k)+':'+JSON.stringify(o[k])).join(',')+'}';
const enc=b=>Buffer.from(b).toString('base64url');
function dec(s){
 if(typeof s!=='string'||!/^[A-Za-z0-9_-]+$/.test(s))throw Error('invalid base64url');
 const b=Buffer.from(s,'base64url');
 if(enc(b)!==s)throw Error('noncanonical base64url');
 return b;
}
function part(s){
 const b=dec(s);
 if(b.some(v=>v>127))throw Error('non-ASCII member');
 const o=JSON.parse(b.toString('ascii'));
 if(!o||typeof o!=='object'||Array.isArray(o)||compact(o)!==b.toString('ascii'))throw Error('noncanonical member');
 return o;
}
function claims(p,t){
 if(!types.has(t)||!equalKeys(p,types.get(t))||!key(p.iss)||!key(p.aud)||!opaque(p.ref)||!nat(p.iat)) throw Error('invalid claims');
 if(t===POLICY){
  if(!nat(p.ver)||p.ver<1||!nat(p.nbf)||!nat(p.exp)||p.iat>p.nbf+30||p.nbf>=p.exp||p.iat>=p.exp||p.exp-p.iat>43200||!['NO_DIRECT_ANSWER','NO_ASSISTANCE','ALLOW'].includes(p.rule))throw Error('invalid policy');
 }else if(t===ISSUE){
  if(!opaque(p.session)||!hash(p.view_sha256))throw Error('invalid issue');
 }else{
  if(!key(p.issue_iss)||![p.issue_sha256,p.media_sha256,p.view_sha256].every(hash)||!['SESSION_CLUE','HOLD','INCONCLUSIVE'].includes(p.decision)||!(p.decision==='SESSION_CLUE'?opaque(p.session):p.session===''))throw Error('invalid report');
 }
}
export function sign(p,t,kid,seed){
 claims(p,t);
 if(!key(kid)||seed.length!==32)throw Error('invalid signing key');
 const body=enc(compact({alg:'Ed25519',typ:t,kid}))+'.'+enc(compact(p));
 const der=Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]);
 return body+'.'+enc(edsign(null,Buffer.from(body),createPrivateKey({key:der,format:'der',type:'pkcs8'})));
}
function own(o,k){return o!=null&&Object.hasOwn(o,k)?o[k]:undefined;}
export function verify(token,t,trust,aud,ref,now){
 if(typeof token!=='string'||token.length>4096||token.split('.').length!==3)throw Error('invalid token');
 const [A,B,C]=token.split('.'),h=part(A),b=part(B),sig=dec(C);
 if(!equalKeys(h,'alg typ kid')||h.alg!=='Ed25519'||h.typ!==t||!key(h.kid)||sig.length!==64)throw Error('invalid JWS header');
 claims(b,t);
 const rec=own(own(trust,b.iss),h.kid);
 if(!rec||!rec.types.includes(t)||b.aud!==aud||b.ref!==ref||b.iat>now+30)throw Error('untrusted scope');
 if(dec(rec.x).length!==32)throw Error('invalid public key');
 const pub=createPublicKey({format:'jwk',key:{kty:'OKP',crv:'Ed25519',x:rec.x}});
 if(!edverify(null,Buffer.from(A+'.'+B),pub,sig))throw Error('invalid signature');
 return b;
}
export function policy(token,trust,aud,issuer,ref,now,latestVer){
 try{
  const p=verify(token,POLICY,trust,aud,ref,now);
  if(p.iss!==issuer||!nat(latestVer)||p.ver!==latestVer)return 'UNKNOWN';
  if(!(p.nbf<=now&&now<p.exp))return 'INACTIVE';
  return p.rule;
 }catch{return 'UNKNOWN';}
}
export function evidence(issue,report,trust,aud,ref,now,mediaSha256,issuer){
 try{
  const a=verify(issue,ISSUE,trust,aud,ref,now), b=verify(report,REPORT,trust,aud,ref,now);
  if(a.iss!==issuer||!hash(mediaSha256)||b.media_sha256!==mediaSha256||b.issue_iss!==a.iss||b.iat<a.iat||b.issue_sha256!==createHash('sha256').update(issue).digest('hex'))return 'HOLD';
  if(b.decision!=='SESSION_CLUE')return b.decision;
  return b.session===a.session&&b.view_sha256===a.view_sha256?'SESSION_CLUE':'HOLD';
 }catch{return 'HOLD';}
}
