"""Temporary public HTTPS access through Cloudflare, with hidden child windows."""
from pathlib import Path
import hashlib,json,os,re,subprocess,sys,time,urllib.request,zipfile,shutil
import httpx
import tempfile
import ipaddress
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
def hidden(command,log,environment=None):
    with log.open('ab') as output:return subprocess.Popen(command,cwd=ROOT,env=environment,stdin=subprocess.DEVNULL,stdout=output,stderr=output,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)

def package(origin, *, fixed=False):
    parsed = urlsplit(origin)
    if (parsed.scheme not in {"https", "http"} or not parsed.hostname or
            parsed.username is not None or parsed.password is not None or
            parsed.path or parsed.query or parsed.fragment or
            any(ord(c) <= 32 for c in origin) or "\\" in origin or
            (parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"})):
        raise ValueError("Package API must be a bare HTTPS origin or local HTTP origin")
    parsed.port
    try:ipaddress.ip_address(parsed.hostname)
    except ValueError:
        if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?",parsed.hostname):
            raise ValueError("Package API hostname is invalid")
    # The generic HTTPS package has no custom certificate requirement.
    output=ROOT/'ExtSecure Chrome Extension.zip'
    descriptor, name = tempfile.mkstemp(prefix=".extsecure-package-", suffix=".tmp", dir=ROOT)
    os.close(descriptor)
    temporary = Path(name)
    try:
        with zipfile.ZipFile(temporary,'w',zipfile.ZIP_DEFLATED) as archive:
            for file in sorted((ROOT/'extension').rglob('*')):
                relative=file.relative_to(ROOT/'extension')
                if relative.as_posix() == 'INSTALL ON ANOTHER DEVICE.txt':continue  # Generated below for this package's API.
                if not file.is_file() or any(p in {'tests','node_modules','_metadata','__pycache__'} or p.startswith('.') for p in relative.parts):continue
                data=file.read_bytes()
                if relative.as_posix()=='core.js':data=re.sub(r"export const API_ORIGIN = '[^']+';",f"export const API_ORIGIN = '{origin}';",data.decode()).encode()
                elif relative.as_posix()=='manifest.json':
                    value=json.loads(data)
                    connections=origin+(' '+origin.replace('https://','wss://',1) if parsed.scheme=='https' else '')
                    value['content_security_policy']['extension_pages']=re.sub(r'connect-src [^;]+;',f'connect-src {connections};',value['content_security_policy']['extension_pages'])
                    data=json.dumps(value,indent=2).encode()
                elif relative.as_posix()=='rules/navigation.json':
                    value=json.loads(data);value=[r for r in value if r['id']!=3];value.append({'id':3,'priority':200,'action':{'type':'allow'},'condition':{'regexFilter':'^'+re.escape(origin)+'/','resourceTypes':['main_frame'],'isUrlFilterCaseSensitive':True}});data=json.dumps(value).encode()
                elif relative.as_posix()=='workspace-kit.js':data=data.replace(b'http://127.0.0.1:8765',origin.encode())
                archive.writestr(relative.as_posix(),data)
            hosted=bool(re.fullmatch(r'https://[a-z0-9-]+\.onrender\.com',origin))
            availability=('The API and PostgreSQL run on Render and Neon independently of the laptop. Free hosting can sleep; allow about a minute to wake and retry the connection check. Private scheduled reports are prepared in Render and Neon; GitHub sends only a trigger. Local Ollama remains separate.' if hosted else 'The host laptop must stay on with its API and tunnel running.')
            link_note = ('Use the same cloud address on every device; keep the hosting service and database active.' if hosted else
                         'This device has a fixed ts.net hostname while the host laptop, API, gateway and Tailscale remain running.'
                         if fixed else
                         'This URL is temporary and changes when the tunnel is recreated; obtain a rebuilt ZIP after a change.')
            archive.writestr('INSTALL ON ANOTHER DEVICE.txt',f'''ExtSecure {'cloud HTTPS' if hosted else 'fixed public' if fixed else 'temporary public'} API
    API: {origin}
    Extract the ZIP. Open chrome://extensions, enable Developer mode, click Load unpacked and choose this extracted folder. Register/sign in using your own account, complete its approval and authenticator verification, then Add this device and complete device approval. Click Connect Chrome extensions to include installed extensions. No custom certificate installation is needed.
    Updating an existing unpacked copy: replace files in the SAME existing folder, then click Reload on ExtSecure at chrome://extensions. Do not clear its browser data. In My account, click Connect Chrome extensions and allow the inventory permission once. Inventory includes enabled and disabled extensions in this Chrome profile, and refreshes on changes and every minute while Chrome is running. GitHub uploads do not automatically update unpacked extensions; Chrome Web Store distribution is needed for ordinary Chrome-managed automatic updates.
    If Chrome inventory access is allowed but the inventory API is unavailable, use Restart ExtSecure, reopen the extension and sign in. The connected device and saved inventory are retained. A failed read never replaces the stored inventory with an empty snapshot. If the API remains unavailable after reloading, check that this is the actual Chrome extension and that Chrome or organization policy permits extension management.
    {availability} {link_note} Only approved accounts/devices can use protected features.
    ''')
        with zipfile.ZipFile(temporary) as check:
            if check.testzip() is not None:
                raise ValueError("Release archive validation failed")
            version=json.loads(check.read('manifest.json'))['version']
            worker_version=re.search(r"export const VERSION = '([^']+)';",check.read('core.js').decode())
            if not worker_version or worker_version.group(1)!=version:
                raise ValueError("Manifest and worker release versions do not match")
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    return output

def start(wait_for_health=True):
    directory=ROOT/'.private/public-api';directory.mkdir(parents=True,exist_ok=True);state=directory/'state.json'
    if state.exists():
        value=json.loads(state.read_text())
        try:
            with httpx.Client(timeout=8,trust_env=False) as client:
                if client.get(value['origin']+'/health').json().get('service')=='TestAPI':package(value['origin']);return value['origin']
        except (httpx.HTTPError,ValueError):pass
        raise RuntimeError('The previous tunnel is offline. Stop its recorded processes before creating a replacement URL.')
    binary=directory/'cloudflared.exe'
    if not binary.exists():
        request=urllib.request.Request('https://api.github.com/repos/cloudflare/cloudflared/releases/latest',headers={'User-Agent':'ExtSecure-deployment'})
        with urllib.request.urlopen(request,timeout=30) as response:release=json.load(response)
        asset=next(a for a in release['assets'] if a['name']=='cloudflared-windows-amd64.exe')
        with urllib.request.urlopen(asset['browser_download_url'],timeout=60) as response:data=response.read()
        digest=asset.get('digest')
        if not digest or not digest.startswith('sha256:') or hashlib.sha256(data).hexdigest()!=digest.split(':',1)[1]:raise RuntimeError('Cloudflared download did not match the official release digest.')
        binary.write_bytes(data);(directory/'download.json').write_text(json.dumps({'release':release['tag_name'],'sha256':digest}))
    environment=dict(os.environ);environment['EXTSECURE_PUBLIC_GATEWAY']='1'
    gateway=hidden([sys.executable,'-m','uvicorn','scripts.lan_gateway:app','--host','127.0.0.1','--port','8768','--no-proxy-headers','--no-access-log'],directory/'gateway.log',environment)
    time.sleep(1)
    if gateway.poll() is not None:raise RuntimeError('Public gateway failed to start.')
    tunnel_log=directory/'tunnel.log'
    log_offset=tunnel_log.stat().st_size if tunnel_log.exists() else 0
    tunnel=hidden([str(binary),'tunnel','--no-autoupdate','--protocol','http2','--url','http://127.0.0.1:8768'],tunnel_log)
    origin=None
    for _ in range(90):
        with tunnel_log.open('rb') as log:
            log.seek(log_offset);content=log.read().decode(errors='replace')
        match=re.search(r'https://[a-z0-9-]+\.trycloudflare\.com',content)
        if match:origin=match.group();break
        if tunnel.poll() is not None:break
        time.sleep(.5)
    if not origin:
        tunnel.terminate();gateway.terminate();raise RuntimeError('No temporary public URL was issued. Inspect the private tunnel log.')
    state.write_text(json.dumps({'origin':origin,'gateway_pid':gateway.pid,'tunnel_pid':tunnel.pid,'enabled':True,'tunnel_log_offset':log_offset}))
    # Supervision must keep checking the local API while public DNS is settling.
    if not wait_for_health:return origin
    with httpx.Client(timeout=10,trust_env=False) as client:
        for _ in range(30):
            try:
                response=client.get(origin+'/health')
                if response.status_code==200 and response.json().get('service')=='TestAPI':break
            except (httpx.HTTPError,ValueError):pass
            time.sleep(1)
        else:raise RuntimeError('Public HTTPS did not become reachable. Inspect the private tunnel log.')
        assert client.get(origin+'/monitor/api/devices').status_code==401
        assert client.get(origin+'/docs').status_code==404
    package(origin);return origin

if __name__=='__main__':print(start())
