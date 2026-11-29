"""Guards for the macOS LaunchAgent the README tells people to install."""
import importlib.util
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('install_service', Path(__file__).parents[1] / 'scripts' / 'install_service.py')
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)


class ServiceDefinitionTests(unittest.TestCase):
    def test_every_path_is_absolute_and_the_service_restarts_only_after_a_failure(self):
        # launchd needs absolute paths; the sample root stays absolute on the platform
        # running the test so the suite also holds where launchd does not exist.
        root = Path('C:/Applications/Proxman') if sys.platform == 'win32' else Path('/Applications/Proxman')
        payload = service.service_definition(python=sys.executable, root=root)
        self.assertEqual(payload['Label'], 'com.proxman.helper')
        for part in payload['ProgramArguments'][:2] + [payload['WorkingDirectory'], payload['StandardOutPath'], payload['StandardErrorPath']]:
            self.assertTrue(Path(part).is_absolute(), f'{part} must be absolute for launchd')
        self.assertEqual(payload['ProgramArguments'], [sys.executable, str(root / 'scripts' / 'start.py'), '--hide-token'])
        self.assertTrue(payload['RunAtLoad'], 'the documented behaviour is "starts at login"')
        # A clean stop must stay stopped; only a crash is restarted.
        self.assertEqual(payload['KeepAlive'], {'SuccessfulExit': False})
        self.assertEqual(payload['StandardOutPath'], payload['StandardErrorPath'])

    def test_a_non_macos_platform_is_told_what_to_use_instead(self):
        for platform in ['linux', 'win32']:
            with self.assertRaises(ValueError) as raised:
                service.require_macos(platform)
            self.assertIn('start-proxman', str(raised.exception))
        service.require_macos('darwin')


class ServiceInstallTests(unittest.TestCase):
    def test_install_writes_one_loadable_plist_and_uninstall_removes_it(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / 'Logs' / 'helper.log'
            with patch.object(service, 'log_path', return_value=log):
                target = service.write_plist(destination=folder, platform='darwin')
                self.assertEqual(target, Path(folder) / 'com.proxman.helper.plist')
                payload = plistlib.loads(target.read_bytes())
                self.assertEqual(payload['Label'], 'com.proxman.helper')
                self.assertEqual(payload['StandardOutPath'], str(log))
                self.assertTrue(log.parent.is_dir(), 'launchd cannot create the log directory itself')
                mode = target.stat().st_mode
                # The plist is not a secret, but it must be readable by the account launchd runs
                # it as. That property holds on every platform; the exact 0o644 is POSIX-only, and
                # leaving only that assertion meant this check proved nothing on Windows.
                self.assertTrue(mode & stat.S_IREAD, 'the service user must be able to read the plist')
                if os.name == 'posix':
                    self.assertEqual(mode & 0o777, 0o644)
                again = service.write_plist(destination=folder, platform='darwin')
                self.assertEqual(again, target, 'installing twice must not produce a second label')
                self.assertEqual([p.name for p in Path(folder).glob('*.plist')], ['com.proxman.helper.plist'])
                removed_target, removed = service.remove_plist(folder)
                self.assertTrue(removed)
                self.assertEqual(removed_target, target)
                self.assertFalse(service.remove_plist(folder)[1], 'uninstalling twice is not an error')

    def test_the_generated_plist_is_a_valid_property_list(self):
        # plutil is macOS-only, but the property list itself is checkable anywhere: plistlib is the
        # same parser, so the assertion is real on every platform instead of skipped off macOS.
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(service, 'log_path', return_value=Path(folder) / 'helper.log'):
                target = service.write_plist(destination=folder, platform='darwin')
            parsed = plistlib.loads(Path(target).read_bytes())
            self.assertEqual(parsed.get('Label'), service.LABEL)
            self.assertTrue(parsed.get('ProgramArguments'), 'launchd needs something to run')
            self.assertEqual(parsed.get('RunAtLoad'), True)
            if sys.platform == 'darwin' and shutil.which('plutil'):
                result = subprocess.run(['plutil', '-lint', str(target)], capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

class FakeLaunchctl:
    """Deterministic launchctl double. The host launchctl is never invoked by these tests."""

    def __init__(self, print_results=(), bootout_results=()):
        self.queues = {
            'print': list(print_results),
            'bootout': list(bootout_results),
        }
        self.calls = []

    def __call__(self, argv, capture_output, text, timeout):
        self.calls.append(list(argv))
        queue = self.queues[argv[1]]
        if queue:
            result = queue.pop(0)
            if isinstance(result, BaseException):
                raise result
            return result
        return subprocess.CompletedProcess(argv, 0, '', '')


def completed(argv, code=0, stdout='', stderr=''):
    return subprocess.CompletedProcess(argv, code, stdout, stderr)


def loaded_print(plist_path, payload, domain):
    arguments = '\n'.join('        ' + part for part in payload['ProgramArguments'])
    return (
        f'{domain}/{service.LABEL} = {{\n'
        f'    active count = 1\n'
        f'    path = {plist_path}\n'
        f'    type = LaunchAgent\n'
        f'    state = running\n\n'
        f'    program = {payload["ProgramArguments"][0]}\n'
        f'    arguments = {{\n'
        f'{arguments}\n'
        f'    }}\n\n'
        f'    working directory = {payload["WorkingDirectory"]}\n'
        f'}}\n'
    )


class LaunchdRetirementTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.folder = Path(self.temp.name)
        self.target = self.folder / f'{service.LABEL}.plist'
        self.log = self.folder / 'logs' / 'helper.log'
        self.payload = service.service_definition()
        self.domain = 'gui/501'
        self.sleep_calls = []

    def tearDown(self):
        self.temp.cleanup()

    def sleeper(self, seconds):
        self.sleep_calls.append(seconds)

    def write_plist(self):
        with patch.object(service, 'log_path', return_value=self.log):
            return service.write_plist(destination=self.folder, platform='darwin')

    def print_result(self, code=0, stdout='', stderr=''):
        return completed(['launchctl'], code, stdout, stderr)

    def retire(self, fake):
        return service.retire_registered_service(self.target, runner=fake, uid=501, sleeper=self.sleeper)

    def test_absent_plist_is_quiet_and_invokes_no_launchctl(self):
        fake = FakeLaunchctl()
        self.assertEqual(self.retire(fake), 'absent')
        self.assertEqual(fake.calls, [])
        self.assertFalse(self.target.exists())

    def test_unloaded_known_plist_is_removed_without_bootout(self):
        self.write_plist()
        fake = FakeLaunchctl(print_results=[self.print_result(1, stderr='Could not find service')])
        self.assertEqual(self.retire(fake), 'retired-unloaded')
        self.assertEqual(fake.calls, [['launchctl', 'print', f'{self.domain}/{service.LABEL}']])
        self.assertFalse(self.target.exists(), 'an already-unloaded known plist must not reload at the next login')
        self.assertEqual(self.sleep_calls, [])

    def test_loaded_exact_shipped_job_is_booted_out_then_plist_is_removed(self):
        self.write_plist()
        output = loaded_print(os.path.abspath(self.target), self.payload, self.domain)
        fake = FakeLaunchctl(print_results=[self.print_result(0, stdout=output)])
        self.assertEqual(self.retire(fake), 'retired-loaded')
        self.assertEqual(fake.calls, [
            ['launchctl', 'print', f'{self.domain}/{service.LABEL}'],
            ['launchctl', 'bootout', f'{self.domain}/{service.LABEL}'],
        ])
        self.assertFalse(self.target.exists())
        self.assertFalse(any('system' in call for call in fake.calls))

    def test_legacy_program_shape_without_hide_token_is_accepted(self):
        self.write_plist()
        legacy = dict(self.payload)
        legacy['ProgramArguments'] = self.payload['ProgramArguments'][:2]
        self.target.write_bytes(plistlib.dumps(legacy))
        output = loaded_print(os.path.abspath(self.target), legacy, self.domain)
        fake = FakeLaunchctl(print_results=[self.print_result(0, stdout=output)])
        self.assertEqual(self.retire(fake), 'retired-loaded')
        self.assertEqual([call[1] for call in fake.calls], ['print', 'bootout'])

    def test_foreign_loaded_job_and_plist_are_left_intact(self):
        self.write_plist()
        before = self.target.read_bytes()
        foreign = dict(self.payload)
        foreign['ProgramArguments'] = ['/bin/sh', self.payload['ProgramArguments'][1]]
        output = loaded_print(os.path.abspath(self.target), foreign, self.domain)
        fake = FakeLaunchctl(print_results=[self.print_result(0, stdout=output)])
        with self.assertRaises(ValueError) as raised:
            self.retire(fake)
        self.assertIn('foreign or ambiguous', str(raised.exception))
        self.assertEqual(fake.calls, [['launchctl', 'print', f'{self.domain}/{service.LABEL}']])
        self.assertEqual(self.target.read_bytes(), before)

    def test_mismatched_loaded_identity_never_boots_out_or_removes_the_plist(self):
        self.write_plist()
        before = self.target.read_bytes()
        output = loaded_print(os.path.abspath(self.target), self.payload, self.domain)
        output = output.replace(
            f'working directory = {self.payload["WorkingDirectory"]}',
            'working directory = /private/tmp/not-proxman',
        )
        fake = FakeLaunchctl(print_results=[self.print_result(0, stdout=output)])
        with self.assertRaises(ValueError):
            self.retire(fake)
        self.assertEqual([call[1] for call in fake.calls], ['print'])
        self.assertEqual(self.target.read_bytes(), before)

    def test_symlinked_plist_path_is_left_intact_before_identity_or_launchctl(self):
        real = self.folder / 'real.plist'
        real.write_bytes(plistlib.dumps(self.payload))
        fake = FakeLaunchctl()

        def assert_refused():
            with self.assertRaises(ValueError) as raised:
                self.retire(fake)
            self.assertIn('symlink', str(raised.exception))
            self.assertEqual(fake.calls, [])

        try:
            os.symlink(real, self.target)
        except (AttributeError, OSError, NotImplementedError):
            # Windows-hosted CI may not grant symlink privilege. The branch under test only
            # needs Path.is_symlink to report true, so double that exact predicate instead
            # of skipping the refusal coverage.
            with patch.object(Path, 'is_symlink', autospec=True) as is_symlink:
                is_symlink.side_effect = lambda path: path == self.target
                assert_refused()
            self.assertFalse(self.target.exists())
        else:
            assert_refused()
            self.assertTrue(self.target.is_symlink())
            self.assertTrue(real.exists())

    def test_bootout_failure_is_retried_once_and_success_still_removes_plist(self):
        self.write_plist()
        output = loaded_print(os.path.abspath(self.target), self.payload, self.domain)
        fake = FakeLaunchctl(
            print_results=[self.print_result(0, stdout=output)],
            bootout_results=[self.print_result(1, stderr='transient'), self.print_result(0)],
        )
        self.assertEqual(self.retire(fake), 'retired-loaded')
        self.assertEqual([call[1] for call in fake.calls], ['print', 'bootout', 'bootout'])
        self.assertEqual(self.sleep_calls, [service.LAUNCHCTL_RETRY_SECONDS])
        self.assertFalse(self.target.exists())

    def test_persistent_bootout_failure_leaves_the_plist_for_retry_or_diagnosis(self):
        self.write_plist()
        before = self.target.read_bytes()
        output = loaded_print(os.path.abspath(self.target), self.payload, self.domain)
        fake = FakeLaunchctl(
            print_results=[self.print_result(0, stdout=output)],
            bootout_results=[self.print_result(1, stderr='denied'), self.print_result(1, stderr='denied')],
        )
        with self.assertRaises(ValueError) as raised:
            self.retire(fake)
        self.assertIn('bootout failed', str(raised.exception))
        self.assertEqual([call[1] for call in fake.calls], ['print', 'bootout', 'bootout'])
        self.assertEqual(self.target.read_bytes(), before)

    def test_ambiguous_print_failure_is_visible_and_leaves_the_plist_intact(self):
        self.write_plist()
        before = self.target.read_bytes()
        fake = FakeLaunchctl(print_results=[self.print_result(1, stderr='domain pressure')])
        with self.assertRaises(ValueError) as raised:
            self.retire(fake)
        self.assertIn('ambiguous', str(raised.exception))
        self.assertEqual([call[1] for call in fake.calls], ['print'])
        self.assertEqual(self.target.read_bytes(), before)

    def test_launchctl_timeout_becomes_a_visible_error_and_never_removes_the_plist(self):
        self.write_plist()
        before = self.target.read_bytes()
        timeout = subprocess.TimeoutExpired(['launchctl', 'print'], service.LAUNCHCTL_TIMEOUT)
        fake = FakeLaunchctl(print_results=[timeout])
        with self.assertRaises(ValueError) as raised:
            self.retire(fake)
        self.assertIn('timed out', str(raised.exception))
        self.assertEqual([call[1] for call in fake.calls], ['print'])
        self.assertEqual(self.target.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
