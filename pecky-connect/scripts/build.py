from pathlib import Path
from base64 import b64encode
import hashlib, json, re, shutil
root=Path('dist/server');root.mkdir(parents=True,exist_ok=True)
assets={('/' if p.name=='index.html' else '/'+p.name):b64encode(p.read_bytes()).decode() for p in Path('web').iterdir() if p.is_file()}
html=Path('web/index.html').read_text()
login=Path('web/google-login.js').read_bytes()
login_url='/google-login.'+hashlib.sha256(login).hexdigest()[:16]+'.js'
assets[login_url]=b64encode(login).decode()
html=html.replace('src="google-login.js"', 'src="'+login_url+'"')
html_hash=hashlib.sha256(html.encode()).hexdigest()[:16]
assets['/']=assets['/index.'+html_hash+'.html']=b64encode(html.encode()).decode()
script=re.search(r'<script>(.*?)</script>',html,re.S).group(1)
script_hash=b64encode(hashlib.sha256(script.encode()).digest()).decode()
policy="; ".join([
 "default-src 'self'", "base-uri 'self'", "object-src 'none'", "form-action 'self'",
 "script-src 'self' 'sha256-"+script_hash+"' https://accounts.google.com https://cdn.jsdelivr.net",
 "style-src 'self' 'unsafe-inline' https://accounts.google.com",
 "frame-src 'self' https://accounts.google.com",
 "connect-src 'self' https://accounts.google.com https://cdn.jsdelivr.net https://*.livekit.cloud wss://*.livekit.cloud",
 "img-src 'self' data: blob: https://accounts.google.com", "media-src 'self' blob:", "worker-src 'self' blob:"
])
(root/'index.js').write_text('const SITE_CSP='+json.dumps(policy)+';\nconst ASSETS='+json.dumps(assets,separators=(',',':'))+';\n'+Path('server/worker.mjs').read_text())
Path('dist/.openai').mkdir(exist_ok=True);shutil.copy('.openai/hosting.json','dist/.openai/hosting.json')
