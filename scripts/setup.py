#!/usr/bin/env python3
"""Prepare the local helper for Proxman in Google Chrome."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sys

from install_core import install
from install_service import retire_registered_service
from start import root, bundled_core, proxman

HOST = 'com.proxman.helper'
ID_PATTERN = re.compile(r'[a-p]{32}')


def unpacked_extension_id(path, platform):
    value = str(path)
    if platform == 'win32':
        value = re.sub(r'^[a-z](?=:)', lambda match: match[0].upper(), value)
    encoded = value.encode('utf-16-le') if platform == 'win32' else os.fsencode(value)
    return hashlib.sha256(encoded).hexdigest()[:32].translate(
        str.maketrans('0123456789abcdef', 'abcdefghijklmnop'))


def chrome_manifest_directory(state_root):
    if sys.platform == 'win32':
        return state_root / 'native'
    if sys.platform == 'darwin':
        return Path.home() / 'Library' / 'Application Support' / 'Google' / 'Chrome' / 'NativeMessagingHosts'
    config_home = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')
    return config_home / 'google-chrome' / 'NativeMessagingHosts'


def launcher_argv(content, windows):
    """Parse a launcher back into its argv, or None when it is not the exact
    template this installer writes. Posix quoting round-trips through shlex —
    spaces and apostrophes in the state path survive. Windows batch always wraps
    every argument in quotes and doubles percent signs; exclamation marks are
    literal because delayed expansion is disabled."""
    if windows:
        lines = content.splitlines()
        if len(lines) != 4 or lines[:3] != ['@echo off', 'setlocal DisableDelayedExpansion', 'chcp 65001 >nul']:
            return None
        command = lines[3]
        if not command.endswith(' %*'):
            return None
        body = command[:-len(' %*')]
        if not re.fullmatch(r'"[^"]*"( "[^"]*")*', body):
            return None
        return [token.replace('%%', '%') for token in re.findall(r'"([^"]*)"', body)]
    if not content.startswith('#!/bin/sh\nexec ') or not content.endswith(' "$@"\n'):
        return None
    try:
        return shlex.split(content[len('#!/bin/sh\nexec '):-len(' "$@"\n')])
    except ValueError:
        return None


def inspect_registration(manifest_dir, state_root):
    """Classify an existing registration without modifying anything.

    Ownership is structural, never cosmetic: exactly one Proxman extension origin,
    a launcher at the exact canonical layout inside the canonical state root, and
    launcher contents that parse back as this installer's template for that root
    and ID. Symlinks, outside paths and anything unparseable are foreign.
    """
    manifest = manifest_dir / f'{HOST}.json'
    if manifest.is_symlink() or not manifest.is_file():
        return None if not manifest.is_symlink() and not manifest.exists() else {'owned': False, 'manifest': manifest}
    foreign = {'owned': False, 'manifest': manifest}
    try:
        data = json.loads(manifest.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return foreign
    if not isinstance(data, dict) or data.get('name') != HOST or data.get('type') != 'stdio':
        return foreign
    origins = data.get('allowed_origins')
    if not isinstance(origins, list) or len(origins) != 1:
        return foreign
    match = re.fullmatch(r'chrome-extension://([a-p]{32})/', str(origins[0]))
    if not match:
        return foreign
    previous_id = match[1]
    windows = sys.platform == 'win32'
    canonical = os.path.realpath(state_root / 'native' / ('launch.cmd' if windows else 'launch'))
    try:
        raw_launcher = Path(data.get('path') or '')
    except TypeError:
        return foreign
    if raw_launcher.is_symlink():
        # realpath would resolve the link away and hide it: a symlinked launcher is
        # never owned even when its target happens to contain a valid template.
        return foreign
    try:
        launcher = os.path.realpath(raw_launcher)
    except (OSError, RuntimeError, TypeError):
        return foreign
    if launcher != canonical:
        return foreign
    target = Path(launcher)
    if target.is_symlink():
        return foreign
    if not target.is_file():
        return {'owned': True, 'extension_id': previous_id, 'launcher': target,
                'launcher_missing': True, 'manifest': manifest}
    try:
        content = target.read_text(encoding='utf-8')
    except OSError:
        return foreign
    argv = launcher_argv(content, windows)
    if argv is None or len(argv) != 5 or argv[1] != '-I':
        return foreign
    if not argv[2].replace('\\', '/').endswith('scripts/native_host.py'):
        return foreign
    if argv[3] != str(state_root) or argv[4] != previous_id:
        return foreign
    return {'owned': True, 'extension_id': previous_id, 'launcher': target, 'manifest': manifest}


def install_native(extension_id, manifest_dir, state_root, register=False):
    if not ID_PATTERN.fullmatch(extension_id):
        raise ValueError('Use the 32-letter Proxman ID shown on chrome://extensions.')
    state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    # The lease is held across the whole transaction — inspect, replace and, on
    # Windows, register — so a helper cannot start or a registration change
    # underneath the install. A running helper stops everything before any write.
    lease = proxman.runtime_lease(state_root)
    try:
        lease.__enter__()
    except RuntimeError:
        raise ValueError('A Proxman helper is running. Stop it before reinstalling.') from None
    try:
        return _install_native_locked(extension_id, manifest_dir, state_root, register)
    finally:
        lease.__exit__(None, None, None)


def _install_native_locked(extension_id, manifest_dir, state_root, register=False):
    existing = inspect_registration(manifest_dir, state_root)
    if existing and not existing['owned']:
        raise ValueError('This Chrome user already has a Proxman host registration the installer cannot verify as its own.')
    native_dir = state_root / 'native'
    native_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    windows = sys.platform == 'win32'
    launcher = native_dir / ('launch.cmd' if windows else 'launch')
    manifest = manifest_dir / f'{HOST}.json'
    argv = [sys.executable, '-I', str(root / 'scripts' / 'native_host.py'), str(state_root), extension_id]
    if windows:
        # Batch expands percent signs even inside quotes. Disable delayed
        # expansion as well so a path containing an exclamation mark stays literal.
        quoted = ' '.join('"' + argument.replace('%', '%%') + '"' for argument in argv)
        content = '@echo off\nsetlocal DisableDelayedExpansion\nchcp 65001 >nul\n' + quoted + ' %*\n'
    else:
        content = '#!/bin/sh\nexec ' + shlex.join(argv) + ' "$@"\n'
    # Transactional replace: original bytes live only in memory. Any failure —
    # including the Windows registration — restores them or removes the partial
    # write, so the registration is never left half-migrated.
    if native_dir.is_symlink():
        raise ValueError('The Proxman native directory is a symlink; refusing to write through it.')
    for target in (launcher, manifest):
        if target.is_symlink():
            raise ValueError('A registration path is a symlink; refusing to write through it.')
    targets = [launcher, manifest]
    originals = {target: (target.read_bytes() if target.is_file() else None) for target in targets}
    try:
        proxman.private_write(launcher, content)
        if not windows:
            launcher.chmod(0o700)
        manifest_dir.mkdir(parents=True, exist_ok=True)
        proxman.private_write(manifest, json.dumps({
            'name': HOST, 'description': 'Proxman local helper',
            'path': str(launcher), 'type': 'stdio',
            'allowed_origins': [f'chrome-extension://{extension_id}/'],
        }, indent=2))
        if windows and register:
            register_windows(manifest)
    except (OSError, ValueError, KeyError):
        for target, original in originals.items():
            try:
                if original is None:
                    target.unlink(missing_ok=True)
                else:
                    target.write_bytes(original)
            except OSError:
                pass
        raise
    return manifest


def register_windows(manifest):
    """Write the HKCU native-host pointer, never destroying a foreign registration.

    Absent or byte-identical existing values are safe writes. Any different pointer —
    even one at a manifest that looks Proxman-owned — is refused and preserved: there
    is no documented alternate layout, so a divergent registration is for the owner
    to resolve deliberately, not for the installer to overwrite.
    """
    import winreg

    registry_path = 'Software\\Google\\Chrome\\NativeMessagingHosts\\' + HOST
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, registry_path) as key:
            existing = winreg.QueryValueEx(key, '')[0]
    except FileNotFoundError:
        existing = None
    if existing is not None and existing != str(manifest):
        raise ValueError('The Windows registration already points at a different manifest; '
                         'leaving it untouched.')
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, registry_path) as key:
        winreg.SetValueEx(key, '', 0, winreg.REG_SZ, str(manifest))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--extension-id', help='Override the ID derived from the unpacked extension folder')
    parser.add_argument('--with-vpn-gate', action='store_true', help='Add the volunteer-operated fallback route')
    parser.add_argument('--seed', action='store_true', help='Add free routes now instead of waiting for the browser button')
    options = parser.parse_args(argv)
    try:
        state_root = proxman.default_root()
        extension_id = options.extension_id or unpacked_extension_id((root / 'extension').resolve(), sys.platform)
        if not ID_PATTERN.fullmatch(extension_id):
            raise ValueError('Use the 32-letter Proxman ID shown on chrome://extensions.')
        if not bundled_core().is_file():
            install(bundled_core().parent)
        manifest_dir = chrome_manifest_directory(state_root)
        if sys.platform == 'darwin':
            existing = inspect_registration(manifest_dir, state_root)
            if existing is None or existing['owned']:
                retire_registered_service()
        install_native(extension_id, manifest_dir, state_root, register=True)
        if options.seed or options.with_vpn_gate:
            proxman.Store(state_root).setup_free_routes(options.with_vpn_gate)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f'Proxman setup failed: {error}\n')
    print('Proxman helper installed for Google Chrome.')
    print(f'Load the extension from {root / "extension"} if needed, then click Set up Proxman in its settings.')


if __name__ == '__main__':
    main()
