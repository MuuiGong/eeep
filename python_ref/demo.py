"""Local, fixture-only examples. Read docs/SPEC.md before writing an adapter."""
import json, sys, time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from python_ref import eeep

class NoRedirect(HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):raise ValueError('redirect denied')

def read_json(p):return json.loads(Path(p).read_text(encoding='utf-8'))
def main(args):
 mode,path=args[:2]; j=read_json(path)
 if mode=='serve':
  token=eeep.sign(j['policy'],'eeep-policy-v1+jws',j['kid'],bytes.fromhex(j['seed']))
  class Demo(BaseHTTPRequestHandler):
   def log_message(self,*_):return
   def do_GET(self):
    expected='/eeep/v1/policy/'+j['policy']['ref']
    if self.path!=expected:self.send_error(404);return
    body=json.dumps({'policy':token,'current_version':j['policy']['ver']}).encode()
    self.send_response(200);self.send_header('Content-Type','application/json')
    self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(body)))
    self.end_headers();self.wfile.write(body)
  with ThreadingHTTPServer(('127.0.0.1',0),Demo) as s:
   print(s.server_port,flush=True);s.serve_forever()
 elif mode=='query':
  p=urlsplit(args[2]); ctx=j
  if p.scheme!='http' or p.hostname!='127.0.0.1' or not p.port or p.username or p.password or p.query or p.fragment or p.path:raise ValueError('demo loopback only')
  try:
   with build_opener(NoRedirect()).open(args[2]+'/eeep/v1/policy/'+ctx['ref'],timeout=3) as rr:
    if rr.headers.get_content_type()!='application/json':raise ValueError('unexpected content type')
    buf=rr.read(8193)
    if len(buf)>8192:raise ValueError('response too large')
   res=json.loads(buf); verdict=eeep.policy(res['policy'],ctx['trust'],ctx['aud'],ctx['iss'],ctx['ref'],ctx['now'],res['current_version'])
  except (OSError,KeyError,ValueError,TypeError):verdict='UNKNOWN'
  print(verdict)
 elif mode=='assist':
  gate=eeep.policy(j['token'],j['trust'],j['aud'],j['iss'],j['ref'],j['now'],j['current_version'])
  print({'NO_DIRECT_ANSWER':'HINT_ONLY','NO_ASSISTANCE':'BLOCK_ASSISTANCE','ALLOW':'ALLOW_ANSWER','INACTIVE':'ALLOW_ANSWER','UNKNOWN':'UNVERIFIED'}.get(gate,'UNVERIFIED'))
 elif mode=='policy':
  print(eeep.policy(j['token'],j['trust'],j['aud'],j['iss'],j['ref'],j['now'],j['current_version']))
 elif mode=='evidence':
  print(eeep.evidence(j['issue'],j['report'],j['trust'],j['aud'],j['ref'],j['now'],j['media_sha256'],j['iss']))
 elif mode=='sign':
  print(eeep.sign(j['claims'],j['typ'],j['kid'],bytes.fromhex(j['seed'])))
 else:raise ValueError('unknown command')

if __name__=='__main__':main(sys.argv[1:])
