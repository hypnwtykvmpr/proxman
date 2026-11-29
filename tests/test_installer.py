import importlib.util
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

spec = importlib.util.spec_from_file_location('installer', Path(__file__).parents[1] / 'scripts' / 'install_core.py')
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)

class InstallerTests(unittest.TestCase):
    def test_official_asset_names_for_supported_platforms(self):
        for system, arch, suffix in [('Darwin', 'arm64', 'darwin-arm64.tar.gz'), ('Darwin', 'x86_64', 'darwin-amd64.tar.gz'), ('Linux', 'aarch64', 'linux-arm64.tar.gz'), ('Linux', 'x86_64', 'linux-amd64.tar.gz'), ('Windows', 'AMD64', 'windows-amd64.zip'), ('Windows', 'ARM64', 'windows-arm64.zip')]:
            self.assertTrue(installer.asset_name(system, arch).endswith(suffix))
        with self.assertRaises(ValueError): installer.asset_name('unknown', 'arm64')

    def windows_release(self, payload, digest=None):
        name = installer.asset_name('Windows', 'AMD64')
        return json.dumps({'assets': [{'name': name, 'digest': 'sha256:' + (digest or hashlib.sha256(payload).hexdigest()), 'browser_download_url': f'https://github.com/{installer.REPOSITORY}/releases/download/v{installer.VERSION}/{name}'}]}).encode()

    def test_bad_checksum_never_overwrites_an_installed_core(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory)
            target = destination / 'sing-box.exe'; target.write_bytes(b'previous executable')
            with patch.object(installer.platform, 'system', return_value='Windows'), patch.object(installer.platform, 'machine', return_value='AMD64'), patch.object(installer, 'fetch', side_effect=[self.windows_release(b'bad archive', '0' * 64), b'bad archive']):
                with self.assertRaisesRegex(ValueError, 'SHA-256'): installer.install(destination)
            self.assertEqual(target.read_bytes(), b'previous executable')
            self.assertFalse(list(destination.glob('*.download')))

    def test_windows_archive_installs_only_the_verified_executable(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, 'w') as stream:
            stream.writestr('official/sing-box.exe', b'fixture executable')
            stream.writestr('../../outside.txt', b'never extract this file')
        payload = archive.getvalue()
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'bin'
            with patch.object(installer.platform, 'system', return_value='Windows'), patch.object(installer.platform, 'machine', return_value='AMD64'), patch.object(installer, 'fetch', side_effect=[self.windows_release(payload), payload]):
                target = installer.install(destination)
            self.assertEqual(target.read_bytes(), b'fixture executable')
            self.assertEqual([p.name for p in destination.iterdir()], ['sing-box.exe'])

    def test_platform_setup_retires_the_legacy_service_only_on_macos(self):
        from test_quick_setup import setup

        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            core = state / 'core'
            core.touch()
            for platform in ('darwin', 'linux', 'win32'):
                with (self.subTest(platform=platform),
                      patch.object(setup.sys, 'platform', platform),
                      patch.object(setup.proxman, 'default_root', return_value=state),
                      patch.object(setup, 'bundled_core', return_value=core),
                      patch.object(setup, 'inspect_registration', return_value=None),
                      patch.object(setup, 'retire_registered_service', create=True) as retire,
                      patch.object(setup, 'install_native') as register,
                      contextlib.redirect_stdout(io.StringIO())):
                    retire.side_effect = lambda: self.assertFalse(register.called)
                    setup.main([])
                    self.assertEqual(retire.call_count, int(platform == 'darwin'))
                    register.assert_called_once()

if __name__ == '__main__': unittest.main()
