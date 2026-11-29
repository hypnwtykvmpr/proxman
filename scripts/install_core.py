#!/usr/bin/env python3
"""Download an official sing-box release and verify its GitHub SHA-256 digest."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import tarfile
import urllib.request
import zipfile

VERSION = '1.14.4'
REPOSITORY = 'SagerNet/sing-box'

def asset_name(system, machine, version=VERSION):
    systems = {'Darwin': 'darwin', 'Linux': 'linux', 'Windows': 'windows'}
    machines = {'arm64': 'arm64', 'aarch64': 'arm64', 'x86_64': 'amd64', 'amd64': 'amd64'}
    if system not in systems or machine.lower() not in machines:
        raise ValueError('Supported systems: macOS, Linux, Windows; architectures: arm64 and x86-64.')
    return f"sing-box-{version}-{systems[system]}-{machines[machine.lower()]}.{'zip' if system == 'Windows' else 'tar.gz'}"

def fetch(url, limit=150_000_000):
    request = urllib.request.Request(url, headers={'User-Agent': 'Proxman-core-installer/0.1', 'Accept': 'application/vnd.github+json' if 'api.github.com' in url else 'application/octet-stream'})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError('Download exceeded its expected size.')
    return data

def install(destination, version=VERSION):
    name = asset_name(platform.system(), platform.machine(), version)
    release = json.loads(fetch(f'https://api.github.com/repos/{REPOSITORY}/releases/tags/v{version}', limit=2_000_000))
    asset = next((a for a in release['assets'] if a['name'] == name), None)
    if not asset or not str(asset.get('digest', '')).startswith('sha256:'):
        raise ValueError('The official release does not provide the expected asset and SHA-256 digest. Install from the upstream release page manually.')
    url = asset['browser_download_url']
    if not url.startswith(f'https://github.com/{REPOSITORY}/releases/download/v{version}/'):
        raise ValueError('Unexpected upstream download URL.')
    data = fetch(url)
    digest = hashlib.sha256(data).hexdigest()
    if digest != asset['digest'].split(':', 1)[1]:
        raise ValueError('SHA-256 verification failed. Nothing was installed.')
    binary_name = 'sing-box.exe' if platform.system() == 'Windows' else 'sing-box'
    if name.endswith('.zip'):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = [entry for entry in archive.infolist() if entry.filename.split('/')[-1] == binary_name and not entry.is_dir()]
            if len(entries) != 1 or entries[0].file_size > 150_000_000: raise ValueError('Unexpected release archive.')
            binary = archive.read(entries[0])
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
            entries = [entry for entry in archive.getmembers() if entry.name.split('/')[-1] == binary_name and entry.isfile()]
            if len(entries) != 1 or entries[0].size > 150_000_000: raise ValueError('Unexpected release archive.')
            binary = archive.extractfile(entries[0]).read()
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / binary_name
    temporary = target.with_suffix('.download')
    try:
        with temporary.open('wb') as stream: stream.write(binary)
        temporary.chmod(0o755)
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    print(f'Installed official sing-box {version}: {target}\nVerified archive SHA-256: {digest}')
    print(f'Upstream source and license: https://github.com/{REPOSITORY}/tree/v{version}')
    return target

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, default=Path(__file__).resolve().parents[1] / 'bin')
    args = parser.parse_args()
    try: install(args.destination)
    except (OSError, ValueError, KeyError) as error: parser.exit(1, f'Core installation failed: {error}\n')
