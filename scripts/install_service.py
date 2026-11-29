#!/usr/bin/env python3
"""Install the macOS per-user LaunchAgent that README documents.

The README describes `~/Library/LaunchAgents/com.proxman.helper.plist` as starting
the helper at login. That file was never shipped or generated, so the documented
commands referred to nothing. This writes the real plist; writing it is a local
file operation, while loading it into launchd is left to the human so a service is
never started without being asked for.

    python3 scripts/install_service.py install     # write the plist
    python3 scripts/install_service.py print       # show it without writing
    python3 scripts/install_service.py uninstall   # remove it

macOS only. Linux and Windows keep using start-proxman.sh / start-proxman.cmd.
"""
import argparse
import os
import plistlib
import stat
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LABEL = 'com.proxman.helper'
LAUNCHCTL_TIMEOUT = 15
LAUNCHCTL_RETRY_SECONDS = 0.2


def launch_agents(destination=None):
    return Path(destination) if destination else Path.home() / 'Library' / 'LaunchAgents'


def log_path():
    return Path.home() / 'Library' / 'Application Support' / 'Proxman' / 'helper.log'


def require_macos(platform=None):
    platform = sys.platform if platform is None else platform
    if platform != 'darwin':
        raise ValueError(
            'This installer writes a macOS LaunchAgent. On Linux or Windows use '
            'start-proxman.sh / start-proxman.cmd and keep the window open.'
        )


def service_definition(python=None, root=None):
    """Return the LaunchAgent payload. Every path is absolute, as launchd requires."""
    python = python or sys.executable
    root = Path(root or ROOT)
    log = log_path()
    return {
        'Label': LABEL,
        'ProgramArguments': [python, str(root / 'scripts' / 'start.py'), '--hide-token'],
        'WorkingDirectory': str(root),
        'RunAtLoad': True,
        # Restart after a crash or non-zero exit, but stay down after a clean stop
        # so `launchctl kickstart -k` and a deliberate Ctrl+C behave differently.
        'KeepAlive': {'SuccessfulExit': False},
        'ThrottleInterval': 10,
        'ProcessType': 'Background',
        'StandardOutPath': str(log),
        'StandardErrorPath': str(log),
    }


def write_plist(destination=None, python=None, root=None, platform=None):
    require_macos(platform)
    folder = launch_agents(destination)
    folder.mkdir(parents=True, exist_ok=True)
    log_path().parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = folder / f'{LABEL}.plist'
    data = plistlib.dumps(service_definition(python, root))
    target.write_bytes(data)
    target.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
    return target


def remove_plist(destination=None):
    target = launch_agents(destination) / f'{LABEL}.plist'
    if target.exists():
        target.unlink()
        return target, True
    return target, False


def normalized(value):
    return os.path.normpath(str(value))


def user_domain(uid=None):
    """The only launchd domain the native setup migration may touch."""
    if uid is None:
        uid = os.getuid()
    return f'gui/{uid}'


def run_launchctl(args, runner):
    """Run launchctl without a shell and make execution failures visible."""
    try:
        return runner(['launchctl', *args], capture_output=True, text=True, timeout=LAUNCHCTL_TIMEOUT)
    except subprocess.TimeoutExpired as error:
        raise ValueError(f'launchctl {args[0]} timed out; leaving {LABEL} unchanged.') from error
    except OSError as error:
        raise ValueError(f'launchctl {args[0]} could not run; leaving {LABEL} unchanged: {error}') from error


def proxman_shape(payload):
    """Return the exact shipped job identity, or None for foreign/ambiguous input.

    The accepted ProgramArguments shapes are the two shipped forms: the current
    ``start.py --hide-token`` job and the legacy job without that flag. Both must
    use absolute paths and a working directory exactly equal to the source root
    containing ``scripts/start.py``. Anything else is not Proxman ownership proof.
    """
    if not isinstance(payload, dict) or payload.get('Label') != LABEL:
        return None
    arguments = payload.get('ProgramArguments')
    if not isinstance(arguments, list) or len(arguments) not in (2, 3):
        return None
    if not all(isinstance(part, str) and part for part in arguments):
        return None
    if arguments[2:] not in ([], ['--hide-token']):
        return None
    program, start = arguments[0], arguments[1]
    if not os.path.isabs(program) or not os.path.isabs(start):
        return None
    if not Path(program).name.lower().startswith('python'):
        return None
    start_path = Path(start)
    if start_path.name != 'start.py' or start_path.parent.name != 'scripts':
        return None
    root = start_path.parent.parent
    working = payload.get('WorkingDirectory')
    if not isinstance(working, str) or not os.path.isabs(working):
        return None
    if normalized(working) != normalized(root):
        return None
    return {
        'program': program,
        'arguments': arguments,
        'workingDirectory': working,
    }


def plist_shape(path):
    try:
        payload = plistlib.loads(Path(path).read_bytes())
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None
    return proxman_shape(payload)


def parse_launchctl_print(output, domain):
    """Conservatively extract the loaded identity from `launchctl print`.

    Apple does not promise a stable machine-readable format. This parser therefore
    accepts only the exact small shape it understands; any drift produces None and
    the job is left alone rather than mistakenly retired.
    """
    lines = output.splitlines()
    if not lines or lines[0].strip() != f'{domain}/{LABEL} = {{':
        return None
    values = {}
    index = 1
    while index < len(lines):
        stripped = lines[index].strip()
        if stripped.startswith('path = '):
            values['path'] = stripped[len('path = '):]
        elif stripped.startswith('program = '):
            values['program'] = stripped[len('program = '):]
        elif stripped.startswith('working directory = '):
            values['working directory'] = stripped[len('working directory = '):]
        elif stripped == 'arguments = {':
            arguments = []
            index += 1
            while index < len(lines) and lines[index].strip() != '}':
                argument = lines[index].strip()
                if argument.endswith(','):
                    argument = argument[:-1]
                arguments.append(argument)
                index += 1
            if index == len(lines):
                return None
            values['arguments'] = arguments
        index += 1
    if not {'path', 'program', 'working directory', 'arguments'} <= set(values):
        return None
    if Path(values['path']).name != f'{LABEL}.plist':
        return None
    shape = proxman_shape({
        'Label': LABEL,
        'ProgramArguments': values['arguments'],
        'WorkingDirectory': values['working directory'],
    })
    if shape is None or normalized(values['program']) != normalized(shape['program']):
        return None
    shape['path'] = values['path']
    return shape


def matching_loaded_service(plist_path, print_output, domain):
    """Prove the plist on disk and the loaded job are the same Proxman service."""
    disk = plist_shape(plist_path)
    loaded = parse_launchctl_print(print_output, domain)
    if disk is None or loaded is None:
        return None
    if normalized(loaded['path']) != normalized(os.path.abspath(os.fspath(plist_path))):
        return None
    if loaded['arguments'] != disk['arguments']:
        return None
    if normalized(loaded['workingDirectory']) != normalized(disk['workingDirectory']):
        return None
    return disk


def launchctl_detail(result):
    text = (result.stderr or result.stdout or '').strip().splitlines()
    return text[0] if text else f'exit status {result.returncode}'


def service_not_found(result):
    text = (result.stdout + '\n' + result.stderr).lower()
    return 'could not find service' in text


def retire_registered_service(plist_path=None, *, runner=subprocess.run, uid=None, sleeper=time.sleep):
    """Retire the exact previously shipped Proxman LaunchAgent, if present.

    This callable is for the normal native-setup migration path, not the optional
    standalone install/uninstall CLI. It returns ``absent`` when there is no plist,
    ``retired-unloaded`` when a proven Proxman plist was not loaded in launchd, and
    ``retired-loaded`` after exact plist+loaded-identity agreement, a successful
    per-user ``launchctl bootout``, and plist removal. Foreign, symlinked,
    malformed, or ambiguous jobs/paths and launchctl failures raise ValueError;
    those paths are never booted out or removed.
    """
    target_path = Path(plist_path) if plist_path else launch_agents() / f'{LABEL}.plist'
    if target_path.is_symlink():
        raise ValueError(f'{target_path} is a symlink, not a directly installed Proxman plist; leaving it unchanged.')
    if not target_path.exists():
        return 'absent'
    if plist_shape(target_path) is None:
        raise ValueError(f'{target_path} is not a recognizable Proxman LaunchAgent; leaving it unchanged.')
    domain = user_domain(uid)
    service_target = f'{domain}/{LABEL}'
    probe = run_launchctl(['print', service_target], runner)
    if probe.returncode != 0:
        if not service_not_found(probe):
            raise ValueError(f'launchctl print was ambiguous; leaving {LABEL} unchanged: {launchctl_detail(probe)}')
        try:
            target_path.unlink()
        except OSError as error:
            raise ValueError(f'could not remove the retired Proxman plist {target_path}: {error}') from error
        return 'retired-unloaded'
    if matching_loaded_service(target_path, probe.stdout, domain) is None:
        raise ValueError(f'{LABEL} is loaded by a foreign or ambiguous job; leaving it unchanged.')
    bootout = run_launchctl(['bootout', service_target], runner)
    if bootout.returncode != 0:
        sleeper(LAUNCHCTL_RETRY_SECONDS)
        bootout = run_launchctl(['bootout', service_target], runner)
    if bootout.returncode != 0:
        raise ValueError(f'launchctl bootout failed; leaving {LABEL} unchanged: {launchctl_detail(bootout)}')
    try:
        target_path.unlink()
    except OSError as error:
        raise ValueError(f'{LABEL} was booted out but its plist could not be removed: {error}') from error
    return 'retired-loaded'


def main(argv=None):
    parser = argparse.ArgumentParser(description='Install the Proxman macOS LaunchAgent')
    parser.add_argument('action', choices=['install', 'print', 'uninstall'])
    parser.add_argument('--destination', help='LaunchAgents directory (default: ~/Library/LaunchAgents)')
    options = parser.parse_args(argv)
    try:
        if options.action == 'print':
            sys.stdout.write(plistlib.dumps(service_definition()).decode())
            return 0
        if options.action == 'uninstall':
            target, removed = remove_plist(options.destination)
            print(f'{"Removed" if removed else "Not installed:"} {target}')
            if removed:
                print(f'If it was loaded: launchctl bootout gui/$(id -u)/{LABEL}')
            return 0
        target = write_plist(options.destination)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    print(f'Wrote {target}')
    print('Start it now (optional):')
    print(f'  launchctl bootstrap gui/$(id -u) "{target}"')
    print('Without that step it starts at your next login.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
