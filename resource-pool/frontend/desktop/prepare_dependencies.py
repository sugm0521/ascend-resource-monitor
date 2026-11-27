"""Fetch the pinned WebView2 SDK and verify it before extracting build inputs."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import urllib.request
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, help='Use an offline copy of the pinned .nupkg')
    args = parser.parse_args()
    destination = Path(__file__).resolve().parent / 'deps'
    manifest = json.loads((destination / 'manifest.json').read_text(encoding='utf-8'))
    if args.archive:
        raw = args.archive.read_bytes()
    else:
        with urllib.request.urlopen(manifest['url'], timeout=60) as response:
            raw = response.read()
    if hashlib.sha256(raw).hexdigest() != manifest['sha256']:
        raise ValueError('WebView2 SDK SHA256 mismatch; no files were extracted')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for member in manifest['extracted']:
            target = destination / Path(member).name
            target.write_bytes(archive.read(member))
    print(json.dumps({'version': manifest['version'], 'verified': True,
                      'files': [Path(name).name for name in manifest['extracted']]}))


if __name__ == '__main__':
    main()
