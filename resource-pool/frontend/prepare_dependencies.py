"""Download public release dependencies; no access to an existing deployment."""
import argparse,hashlib,json,platform,subprocess,sys,urllib.request
from pathlib import Path
HERE=Path(__file__).resolve().parent
def architecture():
    return {'aarch64':'arm64','arm64':'arm64','x86_64':'amd64','amd64':'amd64'}.get(platform.machine().lower())
def digest(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',required=True);p.add_argument('--arch',choices=['amd64','arm64'],default=architecture());p.add_argument('--python-version',default='311');a=p.parse_args()
    if not a.arch:raise SystemExit('Select a supported architecture')
    root=Path(a.output).resolve();root.mkdir(parents=True,exist_ok=True)
    lock=json.loads((HERE/'dependencies.json').read_text())
    for name,entry in lock.items():
        record=entry[a.arch];target=root/(name+'.tar.gz')
        if target.exists():
            if digest(target)!=record['sha256']:raise SystemExit('Existing dependency checksum mismatch: '+str(target))
            continue
        temp=target.with_suffix('.download')
        print('Downloading '+name,flush=True)
        with urllib.request.urlopen(record['url'],timeout=60) as src,temp.open('wb') as dst:
            while True:
                chunk=src.read(1024*1024)
                if not chunk:break
                dst.write(chunk)
        if digest(temp)!=record['sha256']:raise SystemExit('Dependency checksum mismatch: '+name)
        temp.replace(target)
    wheels=root/'wheels';wheels.mkdir(exist_ok=True)
    machine='aarch64' if a.arch=='arm64' else 'x86_64'
    subprocess.run([sys.executable,'-m','pip','download','--index-url','https://pypi.org/simple','--only-binary=:all:', '--platform','manylinux2014_'+machine,'--python-version',a.python_version,'--implementation','cp','--dest',str(wheels),'-r',str(HERE/'requirements.txt')],check=True)
    records={p.name:digest(p) for p in wheels.glob('*.whl')}
    (root/'prepared.json').write_text(json.dumps({'arch':a.arch,'python_version':a.python_version,'wheels':records},indent=2))
    print('Dependencies prepared: '+str(root))
if __name__=='__main__':main()
