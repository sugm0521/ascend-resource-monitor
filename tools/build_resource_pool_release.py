"""Build portable admin/user ZIPs from this checkout without deployment state."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def copy_source(source, destination):
    shutil.copytree(source, destination, ignore=shutil.ignore_patterns(
        '__pycache__', '*.pyc', '*.pdb', '*.dll', '*.exe', 'desktop-build', 'SHA256.json'))


def pack(folder, output, *, backend=False):
    index_name = 'MANIFEST.json' if backend else 'SHA256.json'
    files = {p.relative_to(folder).as_posix(): {'bytes': p.stat().st_size, 'sha256': digest(p)}
             for p in sorted(folder.rglob('*')) if p.is_file() and p.name != index_name}
    manifest = json.loads((folder/index_name).read_text()) if backend else {}
    if backend:
        manifest['files'] = files
    else:
        manifest = files
    (folder/index_name).write_text(json.dumps(manifest, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name in [*files, index_name]:
            archive.write(folder/name, (folder.name+'/' if backend else '')+name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT/'dist/resource-pool')
    parser.add_argument('--desktop-exe', type=Path,
                        default=ROOT/'resource-pool/frontend/desktop-build/资源池客户端.exe')
    args = parser.parse_args()
    if not args.desktop_exe.is_file():
        parser.error('Build the desktop client first or provide --desktop-exe')
    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='resource-pool-release-') as temporary:
        work = Path(temporary)
        admin, user = work/'admin', work/'user'
        (admin/'packages').mkdir(parents=True)
        user.mkdir()
        front = work/'frontend'
        copy_source(ROOT/'resource-pool/frontend', front)
        shutil.copy2(args.desktop_exe, front/'client/资源池客户端.exe')
        pack(front, admin/'packages/resource-pool-frontend.zip')
        back = work/'ssh-gate-backend-0.3.0'
        copy_source(ROOT/'resource-pool/backend', back)
        pack(back, admin/'packages/ssh-gate-backend-0.3.0.zip', backend=True)
        copy_source(ROOT/'resource-pool/frontend/client', user/'client')
        shutil.copy2(args.desktop_exe, user/'资源池客户端.exe')
        for role, folder, guide in [('admin', admin, 'admin-deployment.md'), ('user', user, 'user-guide.md')]:
            shutil.copytree(ROOT/'skills/resource-pool', folder/'skills/resource-pool')
            text = (ROOT/'docs/resource-pool'/guide).read_text(encoding='utf-8')
            text = text.replace('../../skills/resource-pool/', 'skills/resource-pool/')
            text = text.replace('../../resource-pool/frontend/desktop/deps/LICENSE.txt',
                                '第三方组件/WebView2-LICENSE.txt')
            (folder/'使用说明.md').write_text(text, encoding='utf-8')
            notice = folder/'第三方组件'
            notice.mkdir()
            shutil.copy2(ROOT/'resource-pool/frontend/desktop/deps/LICENSE.txt', notice/'WebView2-LICENSE.txt')
            pack(folder, args.output/('resource-pool-'+role+'.zip'))
    results = [{'name': p.name, 'bytes': p.stat().st_size, 'sha256': digest(p)}
               for p in sorted(args.output.glob('resource-pool-*.zip'))]
    (args.output/'release.json').write_text(json.dumps(results, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(results, ensure_ascii=False))


if __name__ == '__main__':
    main()
