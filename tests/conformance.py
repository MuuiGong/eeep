"""Cross-runtime black-box tests (including real local HTTP, not hosted products)."""
import base64, contextlib, copy, hashlib, json, select, subprocess, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from python_ref import eeep

ROOT=Path(__file__).resolve().parents[1]
RUN={'python':[sys.executable,'-m','python_ref.demo'],'node':['node','node_ref/demo.mjs']}
AUD='demo-assistant'
NOW=1800000120
REF=eeep.b64(b'\x01'*16)
SESSION=eeep.b64(b'\x02'*16)
P='eeep-policy-v1+jws';I='eeep-issue-v1+jws';R='eeep-report-v1+jws'
# Public deterministic test keys. Never use for deployed instances.
ISS={'lms_py':(bytes.fromhex('11'*32),[P,I]),'lms_js':(bytes.fromhex('22'*32),[P,I]),'optical_lab':(bytes.fromhex('33'*32),[R])}
TRUST={n:{'fixture':{'x':eeep.b64(Ed25519PrivateKey.from_private_bytes(s).public_key().public_bytes_raw()),'types':t}} for n,(s,t) in ISS.items()}
DIGEST=hashlib.sha256(b'sample-image-placeholder').hexdigest()
COUNT=0

def invoke(lang,mode,payload,extra=()):
 with tempfile.TemporaryDirectory() as d:
  f=Path(d)/'input.json';f.write_text(json.dumps(payload),encoding='utf-8')
  return subprocess.check_output(RUN[lang]+[mode,str(f),*extra],cwd=ROOT,timeout=10,text=True).strip()
@contextlib.contextmanager
def server(lang,payload):
 with tempfile.TemporaryDirectory() as d:
  f=Path(d)/'fixture.json';f.write_text(json.dumps(payload),encoding='utf-8')
  p=subprocess.Popen(RUN[lang]+['serve',str(f)],cwd=ROOT,stdout=subprocess.PIPE,text=True)
  try:
   if not select.select([p.stdout],[],[],6)[0]:raise RuntimeError('server did not start')
   port=int(p.stdout.readline().strip())
   yield 'http://127.0.0.1:'+str(port)
  finally:
   p.terminate()
   try:p.wait(timeout=4)
   except subprocess.TimeoutExpired:p.kill();p.wait()
   p.stdout.close()
def check(name,got,expected):
 global COUNT
 if got!=expected:raise AssertionError((name,got,expected))
 COUNT+=1;print('ok',name)
def policy_claims(issuer):
 return {'iss':issuer,'aud':AUD,'ref':REF,'ver':1,'iat':NOW-120,'nbf':NOW-60,'exp':NOW+60,'rule':'NO_DIRECT_ANSWER'}
def context(issuer):
 return {'trust':TRUST,'aud':AUD,'ref':REF,'iss':issuer,'now':NOW}
def signed(issuer,c,t,lang='python'):
 return invoke(lang,'sign',{'claims':c,'typ':t,'kid':'fixture','seed':ISS[issuer][0].hex()})
def raw_token(issuer,h,p):
 data=eeep.b64(h)+'.'+eeep.b64(p)
 return data+'.'+eeep.b64(Ed25519PrivateKey.from_private_bytes(ISS[issuer][0]).sign(data.encode()))
def mutate(token):
 h,b,s=token.split('.')
 raw=bytearray(eeep.unb64(s));raw[0]^=1
 return h+'.'+b+'.'+eeep.b64(raw)
def run():
 for lang,issuer in [('python','lms_py'),('node','lms_js')]:
  cfg={'kid':'fixture','seed':ISS[issuer][0].hex(),'policy':policy_claims(issuer)}
  with server(lang,cfg) as url:
   for consumer in RUN:
    ctx=context(issuer)
    check(f'{lang} -> {consumer} active HTTP',invoke(consumer,'query',ctx,[url]),'NO_DIRECT_ANSWER')
    check(f'{lang} -> {consumer} ended HTTP',invoke(consumer,'query',ctx|{'now':NOW+60},[url]),'INACTIVE')
    check(f'{lang} -> {consumer} unknown ref HTTP',invoke(consumer,'query',ctx|{'ref':'x'*22},[url]),'UNKNOWN')
  with server(lang,cfg|{'policy':cfg['policy']|{'rule':'ALLOW','ver':2}}) as url:
   for consumer in RUN:
    check(f'{lang} -> {consumer} updated policy HTTP',invoke(consumer,'query',context(issuer),[url]),'ALLOW')
 issuer='lms_py'; pc=policy_claims(issuer); tc=signed(issuer,pc,P)
 head={'alg':'Ed25519','kid':'fixture','typ':P}
 f=eeep.canonical
 closed={'ISS':'wrong'}
 cases=[
  ('active',{},'NO_DIRECT_ANSWER'),
  ('starts at nbf',{'now':pc['nbf']},'NO_DIRECT_ANSWER'),
  ('before nbf',{'now':pc['nbf']-1},'INACTIVE'),
  ('ends at exp',{'now':pc['exp']},'INACTIVE'),
  ('wrong audience',{'aud':'other'},'UNKNOWN'),
  ('wrong issuer',{'iss':'lms_js'},'UNKNOWN'),
  ('wrong ref',{'ref':'A'*22},'UNKNOWN'),
  ('stale cached version',{'current_version':2},'UNKNOWN'),
  ('version from wrong type',{'current_version':'1'},'UNKNOWN'),
  ('altered signature',{'token':mutate(tc)},'UNKNOWN'),
  ('valid signature unsupported type',{'token':raw_token(issuer,f(head|{'typ':'JWT'}),f(pc))},'UNKNOWN'),
  ('valid signature unsupported algorithm',{'token':raw_token(issuer,f(head|{'alg':'none'}),f(pc))},'UNKNOWN'),
  ('valid signature unauthorized key id',{'token':raw_token(issuer,f(head|{'kid':'not_pinned'}),f(pc))},'UNKNOWN'),
  ('duplicate signed member',{'token':raw_token(issuer,f(head),f(pc)[:-1]+b',"ver":1}')},'UNKNOWN'),
  ('unsupported signed claim',{'token':raw_token(issuer,f(head),f(pc|closed))},'UNKNOWN'),
  ('algorithm extension forbidden',{'token':raw_token(issuer,f(head|{'crit':['x']}),f(pc))},'UNKNOWN'),
  ('noncanonical signed number',{'token':raw_token(issuer,f(head),f(pc).replace(b'"ver":1',b'"ver":1e0'))},'UNKNOWN'),
  ('future iat',{'token':signed(issuer,pc|{'iat':NOW+31,'nbf':NOW+31},P)},'UNKNOWN'),
  ('wrong role signing genuine policy',{'token':signed('optical_lab',pc|{'iss':'optical_lab'},P),'iss':'optical_lab'},'UNKNOWN'),
  ('oversized assertion',{'token':'x'*4097},'UNKNOWN'),
 ]
 for c in RUN:
  for n,override,want in [
    ('during',{},'HINT_ONLY'),
    ('after',{'now':pc['exp']},'ALLOW_ANSWER'),
    ('invalid',{'token':mutate(tc)},'UNVERIFIED'),
    ('per-policy no assistance',{'token':signed(issuer,pc|{'rule':'NO_ASSISTANCE'},P)},'BLOCK_ASSISTANCE'),
    ('per-policy allow',{'token':signed(issuer,pc|{'rule':'ALLOW'},P)},'ALLOW_ANSWER'),
  ]:check(c+' mock assistant '+n,invoke(c,'assist',context(issuer)|{'token':tc,'current_version':1}|override),want)
  for name,override,decision in cases:
   check(c+' '+name,invoke(c,'policy',context(issuer)|{'token':tc,'current_version':1}|override),decision)
 for src,other in [('python','node'),('node','python')]:
  ib={'iss':issuer,'aud':AUD,'ref':REF,'iat':NOW-60,'session':SESSION,'view_sha256':'1'*64}
  it=signed(issuer,ib,I,lang=src)
  r={'iss':'optical_lab','aud':AUD,'ref':REF,'iat':NOW,'issue_iss':issuer,'issue_sha256':hashlib.sha256(it.encode()).hexdigest(),'media_sha256':DIGEST,'session':ib['session'],'view_sha256':ib['view_sha256'],'decision':'SESSION_CLUE'}
  rt=signed('optical_lab',r,R,lang=other)
  standard=context(issuer)|{'issue':it,'report':rt,'media_sha256':DIGEST}
  vectors=[
   ('linked evidence',{},'SESSION_CLUE'),
   ('photo substituted',{'media_sha256':'0'*64},'HOLD'),
   ('different signed issuance',{'issue':signed(issuer,ib|{'view_sha256':'2'*64},I)},'HOLD'),
   ('wrong session found',{'report':signed('optical_lab',r|{'session':'k'*22},R)},'HOLD'),
   ('wrong view found',{'report':signed('optical_lab',r|{'view_sha256':'3'*64},R)},'HOLD'),
   ('bad report signature',{'report':mutate(rt)},'HOLD'),
   ('inconclusive',{'report':signed('optical_lab',r|{'decision':'INCONCLUSIVE','session':''},R)},'INCONCLUSIVE'),
   ('no issue',{'issue':''},'HOLD'),
   ('wrong scope',{'aud':'other'},'HOLD'),
   ('wrong pinned issuer',{'iss':'lms_js'},'HOLD'),
   ('audit signed by LMS',{'report':signed(issuer,r|{'iss':issuer},R)},'HOLD'),
  ]
  for lang in RUN:
   for n,ov,res in vectors:check(f'{src}/{other}/{lang} {n}',invoke(lang,'evidence',standard|ov),res)
 for v in json.loads((ROOT/'vectors/policy-v1.json').read_text())['vectors']:
  for c in RUN:check(c+' golden vector: '+v['name'],invoke(c,'policy',v['context']),v['expected'])
 print(f'PASS {COUNT} checks')
if __name__=='__main__':run()
