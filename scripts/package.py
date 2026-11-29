#!/usr/bin/env python3
"""Package authored source only; never include accounts, tokens, or downloaded cores."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import zipfile
from zlib import crc32

ROOT = Path(__file__).resolve().parents[1]
VERSION = json.loads((ROOT / 'package.json').read_text(encoding='utf-8'))['version']
ICONS = {f'icons/shield-gate-{size}.png': size for size in (16, 32, 48, 128)}
PNG_CHUNK_LENGTHS = {b'IHDR': 13, b'sRGB': 1, b'cHRM': 32, b'gAMA': 4, b'pHYs': 9, b'IDAT': None, b'IEND': 0}

SOURCE_FILES = '''
README.md LICENSE package.json
setup-proxman.command setup-proxman.sh setup-proxman.cmd
start-proxman.command start-proxman.sh start-proxman.cmd
extension/manifest.json extension/background.js extension/options.html extension/options.js
extension/popup.html extension/popup.js extension/styles.css extension/lib/routing.js
extension/lib/onboarding.js extension/proton-content.js
extension/lib/pause.js
extension/lib/reload-request.js extension/lib/native-helper.js
companion/proxman.py
scripts/proxmanctl.py scripts/install_core.py scripts/install_service.py scripts/start.py
scripts/package.py scripts/setup.py scripts/native_host.py
docs/agent-api.md
'''.split() + [f'extension/{icon}' for icon in ICONS]

PUBLIC_QA_FILES = '''
.gitignore .github/workflows/test.yml package-lock.json requirements-dev.txt
scripts/live-state.mjs scripts/test_py.py scripts/verify-media.mjs
tests/network_fixtures.py tests/browser_fixture.py tests/browser.e2e.mjs tests/proton.fixture.mjs tests/ui-coverage.mjs tests/ui-actions.mjs
tests/native-messaging.e2e.mjs tests/native-helper.test.mjs
tests/automation.test.mjs tests/live-state.test.mjs
tests/pause-wiring.test.mjs tests/pause.test.mjs tests/property.routing.test.mjs
tests/proton-prefill.test.mjs tests/proton-single-tab.test.mjs tests/reload-request.test.mjs
tests/routing.test.mjs tests/worker.test.mjs
tests/test_api.py tests/test_agent_proton_start.py tests/test_automation.py tests/test_companion.py tests/test_core.py
tests/test_installer.py tests/test_network.py tests/test_oci.py tests/test_owner_profile.py
tests/test_properties.py tests/test_public_index.py tests/test_quick_setup.py
tests/test_service.py tests/test_verification_clicks.py tests/test_vpngate.py
'''.split()

def authored_files(include_qa=False):
    # A repeated path produced a ZIP with two entries of the same name (Python warns and the
    # second copy silently wins). Catch it at the source rather than in the archive.
    names = SOURCE_FILES + (PUBLIC_QA_FILES if include_qa else [])
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise ValueError(f'Authored source list repeats: {", ".join(duplicates)}')
    files = []
    for name in names:
        relative = Path(name)
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError(f'Authored source path is not relative: {name}')
        file = ROOT / relative
        if not file.is_file() or any((ROOT / Path(*relative.parts[:n])).is_symlink() for n in range(1, len(relative.parts) + 1)):
            raise ValueError(f'Authored source is missing or is a symlink: {name}')
        files.append((file, relative))
    return files

def entry_name(prefix, relative):
    """Archive name with forward slashes only, as the ZIP format requires.

    `ZipFile.write` passes the name through `os.path.normpath`, which on Windows
    turns a posix arcname into backslash separators, so a Windows build produced a
    ZIP whose entries were `docs\\validation.md`. Building the entry name here and
    writing it through a `ZipInfo` keeps one shape on every platform.
    """
    return '/'.join(str(part) for part in (prefix, *relative.parts) if str(part)).replace('\\', '/')

PRIVATE_PATTERNS = (
    ('personal filesystem path', re.compile(r'(?i)(?:[a-z]:\\+Users\\+|/(?:Users|home)/)[^\s/"\x27\\]+')),
    ('private key', re.compile(r'^-----BEGIN [A-Z ]*PRIVATE KEY-----\s*$')),
    ('service credential', re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-(?:proj-)?[A-Za-z0-9_-]{30,}|AKIA[A-Z0-9]{16})\b')),
    ('cloud account identifier', re.compile(r'\bocid1\.(?:tenancy|user|instance)\.oc1\.[A-Za-z0-9._-]{32,}\b')),
)
EMAIL = re.compile(r'\b[A-Za-z0-9_.%+\-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b')
EXAMPLE_DOMAINS = {'example.com', 'example.net', 'example.org'}


def validate_icon(data, relative, size):
    # Only raster data and fixed-length rendering information may ship in icons.
    # EXIF, comments, profiles with arbitrary text and trailing data stay out.
    signature = b'\x89PNG\r\n\x1a\n'
    header = struct.pack('>I4sIIBBBBB', 13, b'IHDR', size, size, 8, 6, 0, 0, 0)
    if not data.startswith(signature + header):
        raise ValueError(f'{relative.as_posix()}: expected a {size}px RGBA PNG')
    offset = len(signature)
    has_pixels = False
    while offset + 12 <= len(data):
        length, kind = struct.unpack_from('>I4s', data, offset)
        if kind not in PNG_CHUNK_LENGTHS or (kind == b'IHDR' and offset != len(signature)):
            raise ValueError(f'{relative.as_posix()}: unexpected PNG chunk')
        expected_length = PNG_CHUNK_LENGTHS[kind]
        end = offset + length + 8
        if (end + 4 > len(data) or (expected_length is not None and length != expected_length)
                or crc32(data[offset + 4:end]) != struct.unpack_from('>I', data, end)[0]):
            raise ValueError(f'{relative.as_posix()}: invalid PNG chunk')
        offset = end + 4
        has_pixels |= kind == b'IDAT' and length > 0
        if kind == b'IEND':
            if has_pixels and offset == len(data):
                return
            break
    raise ValueError(f'{relative.as_posix()}: incomplete PNG or trailing data')


def checked_content(file, relative):
    data = file.read_bytes()
    size = ICONS.get(relative.as_posix().removeprefix('extension/'))
    if size is not None:
        validate_icon(data, relative, size)
        return data
    lines = data.decode('utf-8').splitlines()
    for number, line in enumerate(lines, 1):
        for reason, pattern in PRIVATE_PATTERNS:
            if pattern.search(line):
                if reason == 'private key' and relative.as_posix() == 'tests/test_vpngate.py' and lines[number:number + 2] == ['PLACEHOLDER-KEY', '-----END PRIVATE KEY-----']:
                    continue
                raise ValueError(f'{relative.as_posix()}:{number}: {reason}')
        if any(match[1].lower() not in EXAMPLE_DOMAINS and not match[1].endswith(('.test', '.service'))
               for match in EMAIL.finditer(line)):
            raise ValueError(f'{relative.as_posix()}:{number}: contact email')
    return data


def stage_public_source(destination):
    authored = authored_files(include_qa=True)
    validate_manifest(authored)
    files = [(relative, checked_content(file, relative)) for file, relative in authored]
    destination.mkdir()
    try:
        for relative, data in files:
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            if target.suffix in {'.sh', '.command'}:
                target.chmod(0o755)
    except OSError:
        shutil.rmtree(destination)
        raise
    print(f'Staged {len(files)} public source files.')


def package(path, files, prefix=''):
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
        for file, relative in sorted(files, key=lambda item: str(item[1])):
            info = zipfile.ZipInfo(entry_name(prefix, relative))
            info.create_system = 3
            info.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if file.suffix in {'.sh', '.command'} else 0o644
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, checked_content(file, relative))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    path.with_suffix(path.suffix + '.sha256').write_text(f'{digest}  {path.name}\n', encoding='utf-8')
    print(f'{path.name} ({path.stat().st_size:,} bytes) SHA-256 {digest}')

def validate_manifest(files):
    manifest = json.loads((ROOT / 'extension' / 'manifest.json').read_text(encoding='utf-8'))
    if manifest['version'] != VERSION:
        raise ValueError('Extension and package versions differ.')
    lockfile = ROOT / 'package-lock.json'
    if lockfile.exists():
        lock = json.loads(lockfile.read_text(encoding='utf-8'))
        if lock['version'] != VERSION or lock['packages']['']['version'] != VERSION:
            raise ValueError('Package lockfile version differs from the package version.')
    entries = [
        manifest.get('background', {}).get('service_worker'),
        manifest.get('action', {}).get('default_popup'),
        manifest.get('options_page'), manifest.get('options_ui', {}).get('page'),
        manifest.get('devtools_page'), manifest.get('side_panel', {}).get('default_path'),
        *manifest.get('chrome_url_overrides', {}).values(),
        *manifest.get('icons', {}).values(),
    ]
    toolbar_icon = manifest.get('action', {}).get('default_icon')
    if isinstance(toolbar_icon, dict):
        entries.extend(toolbar_icon.values())
    elif toolbar_icon is not None:
        entries.append(toolbar_icon)
    for script in manifest.get('content_scripts', []):
        entries.extend(script.get('js', []) + script.get('css', []))
    for exported in manifest.get('web_accessible_resources', []):
        entries.extend(exported.get('resources', []))
    included = {relative.relative_to('extension').as_posix() for _, relative in files if relative.parts[0] == 'extension'}
    for entry in filter(None, entries):
        if entry not in included:
            raise ValueError(f'Extension entry omitted from package allowlist: {entry}')


def verify_public_index():
    """Require the release checkout to track precisely the staged public files."""
    expected = {relative.as_posix(): '100755' if relative.suffix in {'.sh', '.command'} else '100644'
                for _, relative in authored_files(include_qa=True)}
    raw = subprocess.check_output(['git', 'ls-files', '--stage', '-z'], cwd=ROOT)
    tracked = {}
    for record in raw.decode('utf-8').split('\0'):
        if not record:
            continue
        metadata, name = record.split('\t', 1)
        mode, _, stage = metadata.split()
        if stage != '0':
            raise ValueError('The public index has unmerged entries.')
        tracked[name] = mode
    missing = sorted(expected.keys() - tracked.keys())
    extra = len(tracked.keys() - expected.keys())
    wrong_mode = sorted(name for name in expected.keys() & tracked.keys() if expected[name] != tracked[name])
    if missing or extra or wrong_mode:
        raise ValueError(f'Public index differs from the allowlist. Missing: {missing}. '
                         f'Unexpected file count: {extra}. Incorrect file modes: {wrong_mode}.')
    difference = subprocess.run(['git', 'diff', '--quiet', '--no-ext-diff', '--'], cwd=ROOT,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20)
    if difference.returncode == 1:
        raise ValueError('The worktree differs from the public Git index. Check the staged content before release.')
    difference.check_returncode()
    print(f'Verified {len(tracked)} allowlisted public files and file modes in Git.')


def main(check_only=False):
    files = authored_files()
    validate_manifest(files)
    for file, relative in authored_files(include_qa=True) if check_only else files:
        checked_content(file, relative)
    if check_only:
        print(f'Checked {len(files)} runtime files and {len(PUBLIC_QA_FILES)} public QA files.')
        return
    destination = ROOT / 'dist'
    destination.mkdir(exist_ok=True)
    extension = [(file, relative.relative_to('extension')) for file, relative in files if relative.parts[0] == 'extension']
    package(destination / f'proxman-extension-{VERSION}.zip', extension)
    package(destination / f'proxman-{VERSION}.zip', files, f'proxman-{VERSION}')

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='Check public source and QA files without writing archives')
    mode.add_argument('--check-public', action='store_true', help='Check files and the public Git index without writing archives')
    mode.add_argument('--stage-public', type=Path, metavar='NEW_DIRECTORY', help='Stage a clean source tree without Git history')
    args = parser.parse_args()
    if args.stage_public:
        stage_public_source(args.stage_public)
    elif args.check_public:
        main(check_only=True)
        verify_public_index()
    else:
        main(args.check)
