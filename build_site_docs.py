"""Regenerate shipped docs after editing docs/SPEC.md (needs markdown-it-py)."""
import re
from pathlib import Path
from markdown_it import MarkdownIt
BASE=Path(__file__).resolve().parent
r=MarkdownIt('commonmark',{'html':False}).enable('table')
heading_ids={'Scope and bootstrapping':'scope','Transport and signed representation':'transport','Active policy':'policy','Historical evidence':'evidence','Extensions and conformance':'limits'}
def doc(body,lang,title,nav):
 return f'''<!doctype html>
<html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} | EEEP</title><link href="../assets/site.css" rel="stylesheet"><link rel="icon" href="../assets/mark.svg" type="image/svg+xml"></head>
<body><a class="skip" href="#main">Skip to content</a><header class="mast"><div class="wrap mast-inner">
<a class="brand" href="../"><img class="wordmark" src="../assets/eeep-lockup.svg" width="122" height="39" alt="EEEP"></a><nav aria-label="Main"><a href="../#demo">Demo</a><a href="./">Specification</a><a href="ko.html" lang="ko">한국어</a><a href="https://github.com/MuuiGong/eeep">GitHub</a></nav></div></header>
<main id="main" class="wrap docs"><aside aria-label="On this page">{nav}</aside><article>{body}</article></main>
<footer><div class="wrap foot"><strong>EEEP</strong><span>Experimental draft. Participation required.</span><a href="../">Home</a></div></footer></body></html>'''
src=(BASE/'docs/SPEC.md').read_text()
src=re.sub(r'^# Triple EP 0\.1.*$', '# EEEP specification',src,count=1,flags=re.M)
def anchored(m):
 label=re.sub(r'^\d+\. ','',m[1])
 return f'<h2 id="{heading_ids[label]}">{label}</h2>'
bs=r.render(src)
bs=re.sub(r'<h2>([^<]+)</h2>',anchored,bs)
bs=bs.replace('<h1>EEEP specification</h1>','<h1>EEEP specification</h1><p><strong>Version 0.1</strong> / Experimental wire profile. Read “Triple EP.”</p><h2 id="run-locally">Run locally</h2><p>Clone the <a href="https://github.com/MuuiGong/eeep">EEEP repository on GitHub</a>, install the Python dependency and run the two-runtime conformance tests. No model keys or account are required.</p><pre><code>python -m pip install -r requirements.txt\npython -m tests.conformance</code></pre>')
aside='<strong>Draft 0.1</strong><a href="#run-locally">Run locally</a>'+''.join(f'<a href="#{a}">{k}</a>' for k,a in heading_ids.items())+'<a href="security.html">Trust and abuse assumptions</a>'
(BASE/'site/docs/index.html').write_text(doc(bs,'en','Specification',aside))
s=r.render((BASE/'docs/SECURITY.md').read_text())
s=s.replace('<table>','<div class="table-scroll" tabindex="0"><table>').replace('</table>','</table></div>')
(BASE/'site/docs/security.html').write_text(doc(s,'en','Security notes','<a href="./">Back to the specification</a>'))
ko=(BASE/'docs/README.ko.md').read_text().replace('Triple EP (트리플 이피)','EEEP (트리플 이피)').replace('(SPEC.md)','(./)')
(BASE/'site/docs/ko.html').write_text(doc(r.render(ko),'ko','한국어 소개','<a href="./">영문 명세</a><a href="../#demo">브라우저 데모</a>'))
