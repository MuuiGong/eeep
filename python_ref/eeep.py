"""Triple EP draft reference profiles; no global trust, dynamic keys or image uploads."""
import base64, hashlib, hmac, json, re
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey

HEAD={'alg','typ','kid'}
TYPES={
 'eeep-policy-v1+jws':{'iss','aud','ref','ver','iat','nbf','exp','rule'},
 'eeep-issue-v1+jws':{'iss','aud','ref','session','view_sha256','iat'},
 'eeep-report-v1+jws':{'iss','aud','ref','issue_iss','issue_sha256','media_sha256','session','view_sha256','decision','iat'}
}
KEY_RE=re.compile(r'[A-Za-z0-9_-]{1,64}\Z')
REF_RE=re.compile(r'[A-Za-z0-9_-]{22}\Z')
HASH_RE=re.compile(r'[0-9a-f]{64}\Z')
B64_RE=re.compile(r'[A-Za-z0-9_-]+\Z')
LIMIT=4096

def valid(regex,s):return isinstance(s,str) and regex.fullmatch(s) is not None
def canonical(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def b64(b):return base64.urlsafe_b64encode(b).decode().rstrip('=')
def unb64(s):
 if not valid(B64_RE,s):raise ValueError('invalid base64url')
 try:b=base64.urlsafe_b64decode(s+'='*((-len(s))%4))
 except Exception as e:raise ValueError('invalid base64url') from e
 if b64(b)!=s:raise ValueError('noncanonical base64url')
 return b
def part(s):
 b=unb64(s)
 # Re-encoding the closed ASCII-only JSON profile also rejects duplicate keys,
 # alternate escapes, alternate number spellings and invalid Unicode.
 o=json.loads(b.decode('ascii'))
 if not isinstance(o,dict) or canonical(o)!=b:raise ValueError('noncanonical member')
 return o
def uint(x):return type(x) is int and 0<=x<=9007199254740991
def check_type(x,values):
 if not isinstance(x,str) or x not in values:raise ValueError('invalid type')
def claims(p,typ):
 if set(p)!=TYPES[typ] or not all(valid(KEY_RE,p[k]) for k in ('iss','aud')) or not valid(REF_RE,p['ref']) or not uint(p['iat']):raise ValueError('invalid claims')
 if typ=='eeep-policy-v1+jws':
  if not (uint(p['ver']) and p['ver']>=1 and uint(p['nbf']) and uint(p['exp']) and p['iat']<=p['nbf']+30 and p['nbf']<p['exp'] and p['iat']<p['exp'] and p['exp']-p['iat']<=43200):raise ValueError('invalid time interval')
  check_type(p['rule'],{'NO_DIRECT_ANSWER','NO_ASSISTANCE','ALLOW'})
 elif typ=='eeep-issue-v1+jws':
  if not valid(REF_RE,p['session']) or not valid(HASH_RE,p['view_sha256']):raise ValueError('invalid issue')
 else:
  if not valid(KEY_RE,p['issue_iss']) or not all(valid(HASH_RE,p[k]) for k in ('issue_sha256','media_sha256','view_sha256')):raise ValueError('invalid digest')
  check_type(p['decision'],{'SESSION_CLUE','HOLD','INCONCLUSIVE'})
  if p['decision']=='SESSION_CLUE':
   if not valid(REF_RE,p['session']):raise ValueError('invalid session')
  elif p['session']!='':raise ValueError('non-clue must not name a session')

def sign(p,typ,kid,seed):
 claims(p,typ)
 if not valid(KEY_RE,kid):raise ValueError('invalid key id')
 data=b64(canonical({'alg':'Ed25519','typ':typ,'kid':kid}))+'.'+b64(canonical(p))
 return data+'.'+b64(Ed25519PrivateKey.from_private_bytes(seed).sign(data.encode()))
def verify(token,typ,trust,aud,ref,now):
 if not isinstance(token,str) or len(token)>LIMIT:raise ValueError('invalid token')
 h,p,s=token.split('.'); head=part(h); body=part(p); sig=unb64(s)
 if set(head)!=HEAD or head['alg']!='Ed25519' or head['typ']!=typ or not valid(KEY_RE,head['kid']) or len(sig)!=64:raise ValueError('invalid JWS header')
 claims(body,typ)
 rec=trust.get(body['iss'],{}).get(head['kid'])
 if not rec or typ not in rec['types'] or body['aud']!=aud or body['ref']!=ref or body['iat']>now+30:raise ValueError('untrusted scope')
 try:Ed25519PublicKey.from_public_bytes(unb64(rec['x'])).verify(sig,(h+'.'+p).encode())
 except InvalidSignature as e:raise ValueError('invalid signature') from e
 return body
def policy(token,trust,aud,expected_issuer,ref,now,latest_ver):
 try:p=verify(token,'eeep-policy-v1+jws',trust,aud,ref,now)
 except (ValueError,TypeError,AttributeError,RecursionError):return 'UNKNOWN'
 if p['iss']!=expected_issuer or not uint(latest_ver) or p['ver']!=latest_ver:return 'UNKNOWN'
 if not p['nbf']<=now<p['exp']:return 'INACTIVE'
 return p['rule']
def evidence(issue,report,trust,aud,ref,now,media_sha256,issuer):
 try:
  a=verify(issue,'eeep-issue-v1+jws',trust,aud,ref,now)
  b=verify(report,'eeep-report-v1+jws',trust,aud,ref,now)
  if a['iss']!=issuer or not valid(HASH_RE,media_sha256) or b['media_sha256']!=media_sha256 or b['issue_iss']!=a['iss'] or b['iat']<a['iat'] or not hmac.compare_digest(b['issue_sha256'],hashlib.sha256(issue.encode()).hexdigest()):return 'HOLD'
  if b['decision']!='SESSION_CLUE':return b['decision']
  if b['session']!=a['session'] or b['view_sha256']!=a['view_sha256']:return 'HOLD'
  return 'SESSION_CLUE'
 except (ValueError,TypeError,AttributeError,RecursionError):return 'HOLD'
