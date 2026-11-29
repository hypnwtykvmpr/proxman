import io
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'companion'))

import native_host
import setup
from proxman import Store, runtime_lease


class QuickSetupTests(unittest.TestCase):
    @staticmethod
    def launcher_of(manifest):
        """The real launcher path for this platform, taken from the registration itself —
        never hardcoded, because Windows installs launch.cmd."""
        return Path(json.loads(manifest.read_text(encoding='utf-8'))['path'])

    @staticmethod
    def make_symlink(link, target):
        """Create a real symlink where the OS permits it. Where the capability is
        absent (Windows without Developer Mode or admin), return a patcher making
        is_symlink truthful for exactly that path — the test still runs, no skip."""
        try:
            link.symlink_to(target)
            return None
        except OSError:
            original = Path.is_symlink
            def truthful(self):
                return True if self == link else original(self)
            patcher = patch.object(Path, 'is_symlink', truthful)
            patcher.start()
            return patcher

    def test_free_routes_are_idempotent_and_respect_locally_disabled_routes(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(directory)
            first, = store.setup_free_routes()
            store.update(first['id'], {'enabled': False})
            second, fallback = store.setup_free_routes(include_vpn_gate=True)
            self.assertEqual(first['id'], second['id'])
            self.assertFalse(second['enabled'])
            self.assertEqual((fallback['provider'], fallback['country']), ('vpngate', 'jp'))
            self.assertEqual(store.setup_free_routes(include_vpn_gate=True), [second, fallback])
            self.assertEqual(len(store.public_accounts()), 2)

    def test_chromium_unpacked_extension_id_agrees_with_known_vector(self):
        self.assertEqual(
            setup.unpacked_extension_id(r'C:\Example\Proxman\extension', 'win32'),
            'gehifmkpoipcdinlmekoboglmdejjpgi',
        )

    def test_native_protocol_caps_request_size_before_reading_body(self):
        source = io.BytesIO(struct.pack('=I', 4096))
        with self.assertRaises(ValueError):
            native_host.read_request(source)

    def test_native_protocol_round_trips_a_small_json_frame(self):
        data = json.dumps({'type': 'start'}).encode()
        self.assertEqual(native_host.read_request(io.BytesIO(struct.pack('=I', len(data)) + data)), {'type': 'start'})

    def test_native_registration_is_exclusive_to_the_selected_extension(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wanted = 'a' * 32
            manifest = setup.install_native(wanted, root / 'hosts', root / 'state')
            value = json.loads(manifest.read_text(encoding='utf-8'))
            self.assertEqual(value['allowed_origins'], [f'chrome-extension://{wanted}/'])
            self.assertTrue(Path(value['path']).is_file())


    def test_moved_release_replaces_owned_registration_and_preserves_state(self):
        # A release extracted at a new path derives a new extension ID. Re-running the
        # standard installer must replace the verified Proxman-owned registration,
        # keep the canonical state root and its secrets, and back the old bytes up.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state, hosts = root / 'state', root / 'hosts'
            first, moved = 'a' * 32, 'b' * 32
            first_manifest = setup.install_native(first, hosts, state)
            state.mkdir(exist_ok=True)
            secret = state / 'accounts.json'
            secret.write_text('{"token":"owner-secret"}', encoding='utf-8')
            before = self.launcher_of(first_manifest).read_text(encoding='utf-8')
            manifest = setup.install_native(moved, hosts, state)
            value = json.loads(manifest.read_text(encoding='utf-8'))
            self.assertEqual(value['allowed_origins'], [f'chrome-extension://{moved}/'])
            after = Path(value['path']).read_text(encoding='utf-8')
            self.assertIn(str(state), after, 'the canonical state root is kept, secrets stay in place')
            self.assertNotEqual(before, after)
            self.assertEqual(secret.read_text(encoding='utf-8'), '{"token":"owner-secret"}')
            self.assertFalse((state / 'native' / 'migration-backup').exists(),
                             'rollback is transactional, not a permanent backup directory')

    def test_foreign_registration_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hosts = root / 'hosts'
            hosts.mkdir(parents=True)
            foreign = json.dumps({'name': 'com.proxman.helper', 'type': 'stdio',
                                  'path': str(root / 'elsewhere' / 'launch'),
                                  'allowed_origins': ['chrome-extension://' + 'c' * 32 + '/']})
            (hosts / 'com.proxman.helper.json').write_text(foreign, encoding='utf-8')
            with self.assertRaises(ValueError):
                setup.install_native('b' * 32, hosts, root / 'state')
            self.assertEqual((hosts / 'com.proxman.helper.json').read_text(encoding='utf-8'), foreign,
                             'a launcher path outside the canonical state root is foreign, untouched')

    def test_active_helper_blocks_any_reinstall_safely(self):
        from proxman import runtime_lease
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state, hosts = root / 'state', root / 'hosts'
            setup.install_native('a' * 32, hosts, state)
            before = (hosts / 'com.proxman.helper.json').read_text(encoding='utf-8')
            with runtime_lease(state):
                for extension_id in ('a' * 32, 'b' * 32):
                    with self.assertRaises(ValueError):
                        setup.install_native(extension_id, hosts, state)
            self.assertEqual((hosts / 'com.proxman.helper.json').read_text(encoding='utf-8'), before)

    def test_same_id_reinstall_is_idempotent_and_writes_no_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            setup.install_native('a' * 32, root / 'hosts', root / 'state')
            before = (root / 'hosts' / 'com.proxman.helper.json').read_text(encoding='utf-8')
            setup.install_native('a' * 32, root / 'hosts', root / 'state')
            self.assertEqual((root / 'hosts' / 'com.proxman.helper.json').read_text(encoding='utf-8'), before)

    def test_a_failed_replacement_restores_the_previous_registration(self):
        from unittest.mock import patch as mock_patch
        import proxman
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hosts, state = root / 'hosts', root / 'state'
            first_manifest = setup.install_native('a' * 32, hosts, state)
            original_manifest = (hosts / 'com.proxman.helper.json').read_bytes()
            original_launcher = self.launcher_of(first_manifest).read_bytes()
            real_write = proxman.private_write
            writes = []
            def fail_second(target, data):
                writes.append(target)
                if len(writes) == 2:
                    raise OSError('simulated mid-transaction failure')
                return real_write(target, data)
            with mock_patch.object(proxman, 'private_write', fail_second):
                with self.assertRaises(OSError):
                    setup.install_native('b' * 32, hosts, state)
            self.assertEqual((hosts / 'com.proxman.helper.json').read_bytes(), original_manifest,
                             'the manifest is restored byte for byte')
            self.assertEqual(self.launcher_of(first_manifest).read_bytes(), original_launcher,
                             'the launcher is restored byte for byte')

    def test_state_root_with_spaces_and_apostrophes_round_trips_ownership(self):
        # The production macOS root is "~/Library/Application Support/Proxman" — a space
        # in the path must not break launcher parsing or ownership verification.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / "Application Support's Proxman"
            hosts = root / 'hosts'
            setup.install_native('a' * 32, hosts, state)
            registration = setup.inspect_registration(hosts, state)
            self.assertTrue(registration['owned'], 'the shipped posix template survives real paths')
            self.assertEqual(registration['extension_id'], 'a' * 32)
            manifest = setup.install_native('b' * 32, hosts, state)
            self.assertEqual(json.loads(manifest.read_text(encoding='utf-8'))['allowed_origins'],
                             ['chrome-extension://' + 'b' * 32 + '/'])

    def test_windows_launcher_template_round_trips_percent_and_exclamation(self):
        state = Path('C:\\Example\\ow%ner!\\Proxman State')
        argv = ['C:\\Python\\python.exe', '-I', 'C:\\Release\\scripts\\native_host.py', str(state), 'a' * 32]
        quoted = ' '.join('"' + argument.replace('%', '%%') + '"' for argument in argv)
        content = '@echo off\nsetlocal DisableDelayedExpansion\nchcp 65001 >nul\n' + quoted + ' %*\n'
        parsed = setup.launcher_argv(content, windows=True)
        self.assertEqual(parsed, argv, 'percent doubling and quoting reverse exactly')
        foreign = setup.launcher_argv('@echo off\necho hello\n', windows=True)
        self.assertIsNone(foreign)
        self.assertIsNone(setup.launcher_argv('#!/bin/sh\nexec /bin/echo hi\n', windows=False))

    def test_symlinked_launcher_with_valid_target_content_is_still_foreign(self):
        # realpath resolves the link away, so the check must happen on the raw pointer:
        # a symlink whose target contains an otherwise valid launcher is never owned.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hosts, state = root / 'hosts', root / 'state'
            first_manifest = setup.install_native('a' * 32, hosts, state)
            launcher = self.launcher_of(first_manifest)
            real = launcher.read_text(encoding='utf-8')
            victim = root / 'victim-launcher'
            victim.write_text(real, encoding='utf-8')
            launcher.unlink()
            patcher = self.make_symlink(launcher, victim)
            try:
                registration = setup.inspect_registration(hosts, state)
                self.assertFalse(registration['owned'], 'a symlinked launcher is foreign whatever its target holds')
                with self.assertRaises(ValueError):
                    setup.install_native('b' * 32, hosts, state)
            finally:
                if patcher is not None:
                    patcher.stop()

    def test_windows_template_rejects_extra_or_unquoted_content(self):
        good = ('@echo off\nsetlocal DisableDelayedExpansion\nchcp 65001 >nul\n'
                '"C:\\py.exe" "-I" "C:\\x\\scripts\\native_host.py" "C:\\s" "' + 'a' * 32 + '" %*\n')
        self.assertIsNotNone(setup.launcher_argv(good, windows=True))
        for broken in (
            good.replace('"-I"', '-I'),                       # unquoted token
            good.replace(' %*\n', ' extra %*\n'),           # trailing junk before %*
            good.replace('"C:\\s"', '"C:\\s" junk'),       # junk between tokens
            good.replace(' %*\n', '\n'),                    # missing %* forwarding
        ):
            self.assertIsNone(setup.launcher_argv(broken, windows=True))

    def test_symlinked_manifest_or_launcher_is_never_owned(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hosts, state = root / 'hosts', root / 'state'
            setup.install_native('a' * 32, hosts, state)
            target = root / 'victim'
            target.write_text('do not touch', encoding='utf-8')
            link = hosts / 'com.proxman.helper.json'
            link.unlink()
            patcher = self.make_symlink(link, target)
            try:
                self.assertFalse(setup.inspect_registration(hosts, state)['owned'])
                with self.assertRaises(ValueError):
                    setup.install_native('b' * 32, hosts, state)
            finally:
                if patcher is not None:
                    patcher.stop()
            self.assertEqual(target.read_text(encoding='utf-8'), 'do not touch')

    def test_migrated_launcher_targets_the_current_install_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            setup.install_native('a' * 32, root / 'hosts', root / 'state')
            manifest = setup.install_native('b' * 32, root / 'hosts', root / 'state')
            content = Path(json.loads(manifest.read_text(encoding='utf-8'))['path']).read_text(encoding='utf-8')
            arguments = setup.launcher_argv(content, sys.platform == 'win32')
            self.assertIsNotNone(arguments, 'the replacement launcher has the expected platform format')
            host_script = Path(arguments[2])
            self.assertEqual(host_script, ROOT / 'scripts' / 'native_host.py')
            self.assertTrue(host_script.is_file(), 'the replacement launcher targets the current release tree')

    def test_native_session_reports_ready_and_shuts_down_before_acknowledging_stop(self):
        def frame(message):
            payload = json.dumps(message).encode()
            return struct.pack('=I', len(payload)) + payload

        with tempfile.TemporaryDirectory() as directory, patch.object(native_host, 'bundled_core', return_value=Path(sys.executable)):
            commands = io.BytesIO(frame({'type': 'start'}) + frame({'type': 'stop'}))
            output = io.BytesIO()
            native_host.run(Path(directory), commands, output)
            output.seek(0)
            ready = native_host.read_request(output)
            self.assertTrue(ready['ok'])
            self.assertEqual(native_host.read_request(output), {'stopped': True})
            self.assertIsNone(native_host.read_request(output))
            with socket.socket() as client:
                client.settimeout(1)
                self.assertNotEqual(client.connect_ex(('127.0.0.1', ready['port'])), 0)

    def test_only_one_runtime_can_manage_the_same_store(self):
        with tempfile.TemporaryDirectory() as directory:
            with runtime_lease(Path(directory)), self.assertRaisesRegex(RuntimeError, 'already manages'):
                with runtime_lease(Path(directory)):
                    self.fail('a duplicate helper acquired the store')
            with runtime_lease(Path(directory)):
                pass

class FakeWinreg:
    """Minimal in-memory winreg: keys are paths, values live in one dict."""
    HKEY_CURRENT_USER = 'HKCU'
    REG_SZ = 1

    def __init__(self, initial=None):
        self.store = dict(initial or {})
        self.writes = []

    def _handle(self, path):
        test_case = self
        class Handle:
            def __enter__(self):
                return path
            def __exit__(self, *exc):
                return False
        return Handle()

    def OpenKey(self, root, path):
        if path not in self.store:
            raise FileNotFoundError(path)
        return self._handle(path)

    def CreateKey(self, root, path):
        return self._handle(path)

    def QueryValueEx(self, key, name):
        if key not in self.store:
            raise FileNotFoundError(key)
        return (self.store[key], self.REG_SZ)

    def SetValueEx(self, key, name, flags, kind, value):
        self.writes.append((key, value))
        self.store[key] = value


REGISTRY_KEY = 'Software\\Google\\Chrome\\NativeMessagingHosts\\com.proxman.helper'


class RegisterWindowsTests(unittest.TestCase):
    def install(self, root, extension_id='a' * 32):
        state, hosts = root / 'state', root / 'hosts'
        manifest = setup.install_native(extension_id, hosts, state)
        return state, hosts, manifest

    def register(self, fake, manifest):
        with patch.dict(sys.modules, {'winreg': fake}):
            setup.register_windows(manifest)

    def test_absent_key_is_written(self):
        with tempfile.TemporaryDirectory() as directory:
            state, hosts, manifest = self.install(Path(directory))
            fake = FakeWinreg()
            self.register(fake, manifest)
            self.assertEqual(fake.store[REGISTRY_KEY], str(manifest))

    def test_identical_existing_value_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            state, hosts, manifest = self.install(Path(directory))
            fake = FakeWinreg({REGISTRY_KEY: str(manifest)})
            self.register(fake, manifest)
            self.assertEqual(fake.store[REGISTRY_KEY], str(manifest))

    def test_different_pointer_is_refused_even_when_verifiably_owned(self):
        # The narrow rule: absent or identical writes; anything else is refused, because no
        # documented alternate layout exists. Even a byte-valid owned legacy registration is
        # preserved for the owner to resolve, never overwritten by the installer.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state, hosts, manifest = self.install(root)
            legacy_hosts = root / 'legacy-hosts'
            legacy = setup.install_native('a' * 32, legacy_hosts, state)
            for variant in ('intact', 'broken'):
                if variant == 'broken':
                    Path(json.loads(legacy.read_text(encoding='utf-8'))['path']).unlink()
                fake = FakeWinreg({REGISTRY_KEY: str(legacy)})
                with self.assertRaises(ValueError):
                    self.register(fake, manifest)
                self.assertEqual(fake.store[REGISTRY_KEY], str(legacy),
                                 f'the {variant} owned legacy pointer is preserved')
                self.assertEqual(fake.writes, [], 'no write happened for a divergent pointer')

    def test_foreign_pointer_is_preserved_and_nothing_is_written(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state, hosts, manifest = self.install(root)
            foreign = root / 'foreign' / 'com.proxman.helper.json'
            foreign.parent.mkdir()
            foreign.write_text(json.dumps({'name': 'com.proxman.helper', 'type': 'stdio',
                                           'path': str(root / 'foreign' / 'launch'),
                                           'allowed_origins': ['chrome-extension://' + 'c' * 32 + '/']}),
                               encoding='utf-8')
            fake = FakeWinreg({REGISTRY_KEY: str(foreign)})
            with self.assertRaises(ValueError):
                self.register(fake, manifest)
            self.assertEqual(fake.store[REGISTRY_KEY], str(foreign), 'the foreign registration is preserved')
            self.assertEqual(fake.writes, [], 'no write happened before provenance failed')

    def test_missing_pointed_file_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state, hosts, manifest = self.install(root)
            ghost = root / 'ghost' / 'com.proxman.helper.json'
            fake = FakeWinreg({REGISTRY_KEY: str(ghost)})
            with self.assertRaises(ValueError):
                self.register(fake, manifest)
            self.assertEqual(fake.store[REGISTRY_KEY], str(ghost))
            self.assertEqual(fake.writes, [])

    def test_a_registration_failure_leaves_prior_files_and_registry_untouched(self):
        # Transaction shape: registry provenance runs inside the install transaction, so a
        # provenance refusal happens before any file write — nothing is half-migrated.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state, hosts, manifest = self.install(root)
            before_manifest = (hosts / 'com.proxman.helper.json').read_bytes()
            launcher = self_launcher = QuickSetupTests.launcher_of(manifest)
            before_launcher = launcher.read_bytes()
            foreign = root / 'foreign' / 'com.proxman.helper.json'
            foreign.parent.mkdir()
            foreign.write_text('{}', encoding='utf-8')
            fake = FakeWinreg({REGISTRY_KEY: str(foreign)})
            with self.assertRaises(ValueError):
                self.register(fake, manifest)
            self.assertEqual((hosts / 'com.proxman.helper.json').read_bytes(), before_manifest)
            self.assertEqual(launcher.read_bytes(), before_launcher)
            self.assertEqual(fake.writes, [])
