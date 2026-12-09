"""Golden vectors for third-party implementers. No test key is exported here."""
from pathlib import Path
import sys,json
from python_ref import eeep
from tests.conformance import ISS,TRUST,AUD,REF,NOW,P,policy_claims,mutate

F=Path('vectors/policy-v1.json')
def generate():
 p=policy_claims('lms_py'); token=eeep.sign(p,P,'fixture',ISS['lms_py'][0])
 context={'trust':TRUST,'aud':AUD,'ref':REF,'iss':'lms_py','now':NOW,'current_version':p['ver']}
 return {'format':'eeep-policy-v1','about':'Public synthetic fixture. Reuse these vectors, not their test keys.',
  'vectors':[{'name':name,'context':context|{'token':token}|fields,'expected':want}
   for name,fields,want in [
    ('active',{},'NO_DIRECT_ANSWER'),
    ('ends at exp',{'now':p['exp']},'INACTIVE'),
    ('wrong scope',{'ref':'AAAAAAAAAAAAAAAAAAAAAA'},'UNKNOWN'),
    ('signature changed',{'token':mutate(token)},'UNKNOWN'),
    ('stale version',{'current_version':2},'UNKNOWN')
   ]]}
if 'generate' in sys.argv[1:]:
 F.write_text(json.dumps(generate(),indent=2,sort_keys=True)+'\n',encoding='utf-8')
else:
 assert json.loads(F.read_text())==generate(),'golden vectors changed'
