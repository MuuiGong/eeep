import {readFileSync} from 'node:fs';
import {createServer} from 'node:http';
import {sign,policy,evidence,POLICY} from './eeep.mjs';
const [mode,path,endpoint]=process.argv.slice(2);
const j=JSON.parse(readFileSync(path,'utf8'));
if(mode==='serve'){
 const result=JSON.stringify({policy:sign(j.policy,POLICY,j.kid,Buffer.from(j.seed,'hex')),current_version:j.policy.ver});
 const server=createServer((req,res)=>{
  if(req.method!=='GET'||req.url!=='/eeep/v1/policy/'+j.policy.ref){res.writeHead(404);res.end();return;}
  res.writeHead(200,{'Content-Type':'application/json','Cache-Control':'no-store','Content-Length':Buffer.byteLength(result)});
  res.end(result);
 });
 server.headersTimeout=3000;server.requestTimeout=3000;
 server.listen(0,'127.0.0.1',()=>console.log(server.address().port));
}else if(mode==='query'){
 const url=new URL(endpoint);
 if(url.protocol!=='http:'||url.hostname!=='127.0.0.1'||!url.port||url.username||url.password||url.search||url.hash||url.pathname!=='/')throw Error('demo loopback only');
 let verdict='UNKNOWN';
 try{
  const r=await fetch(new URL('/eeep/v1/policy/'+j.ref,url),{redirect:'error',signal:AbortSignal.timeout(3000)});
  if(r.status!==200||r.headers.get('content-type')?.split(';')[0]!=='application/json')throw Error('unexpected content type');
  const reader=r.body.getReader();const pieces=[];let n=0;
  while(true){const part=await reader.read();if(part.done)break;if((n+=part.value.length)>8192){await reader.cancel();throw Error('response too large');}pieces.push(Buffer.from(part.value));}
  const p=JSON.parse(Buffer.concat(pieces,n).toString('utf8'));
  verdict=policy(p.policy,j.trust,j.aud,j.iss,j.ref,j.now,p.current_version);
 }catch{}
 console.log(verdict);
}else if(mode==='assist'){
 const gate=policy(j.token,j.trust,j.aud,j.iss,j.ref,j.now,j.current_version);
 console.log(({NO_DIRECT_ANSWER:'HINT_ONLY',NO_ASSISTANCE:'BLOCK_ASSISTANCE',ALLOW:'ALLOW_ANSWER',INACTIVE:'ALLOW_ANSWER',UNKNOWN:'UNVERIFIED'})[gate]??'UNVERIFIED');
}else if(mode==='policy'){
 console.log(policy(j.token,j.trust,j.aud,j.iss,j.ref,j.now,j.current_version));
}else if(mode==='evidence'){
 console.log(evidence(j.issue,j.report,j.trust,j.aud,j.ref,j.now,j.media_sha256,j.iss));
}else if(mode==='sign'){
 console.log(sign(j.claims,j.typ,j.kid,Buffer.from(j.seed,'hex')));
}else throw Error('unknown command');
