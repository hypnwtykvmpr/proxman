#!/usr/bin/env python3
"""Run the Python suite in an interpreter that actually has the dev dependencies.

`python3 -m unittest discover` on a bare interpreter silently skipped all thirteen property
tests, which is a false negative: the suite looked green while the Hypothesis properties never
ran. This bootstraps a disposable venv with `requirements-dev.txt` and runs the same discovery
command inside it.

    npm run test:py        (or)  python3 scripts/test_py.py

Pass extra unittest arguments through, e.g. `python3 scripts/test_py.py tests.test_core -v`.
"""

from __future__ import annotations

import os
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENV = ROOT / '.venv-dev'
MARKER = VENV / '.requirements-installed'


def interpreter() -> Path:
    return VENV / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')


CORE_NAMES = {'nt': ('sing-box.exe', 'sing-box'), 'posix': ('sing-box', 'sing-box.exe')}


def core_candidates(root=None, platform=None) -> list[Path]:
    """The bundled core paths this host would execute, in the order it would try them.

    `scripts/install_core.py` installs the official Windows archive's binary as
    `bin/sing-box.exe`, so a Windows host that has the core installed under that name was told
    "cannot run here": the runner looked only for the POSIX name and `test_core` kept skipping on
    a host where the real transport test could have run.
    """
    names = CORE_NAMES['nt' if (platform or os.name) == 'nt' else 'posix']
    return [Path(root or ROOT) / 'bin' / name for name in names]


def bundled_core(root=None, platform=None) -> Path | None:
    """The bundled sing-box, but only when it actually executes on this machine.

    `tests/test_core.py` is skipped unless PROXMAN_SING_BOX names a WireGuard-capable
    executable, and this runner never set it — so `npm run test:py` silently dropped the only
    real transport test on a Mac that had bin/sing-box sitting in the tree. Probe the binary:
    where it is built for another platform the probe fails, the variable stays unset, and the
    skip keeps its honest reason instead of pretending the suite covered the transport.
    """
    for core in core_candidates(root, platform):
        if not core.is_file():
            continue
        try:
            probe = subprocess.run([str(core), 'version'], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            continue
        if probe.returncode == 0 and (probe.stdout or probe.stderr).strip():
            return core
    return None


def core_label(value, root=None) -> str:
    """A printable name for a chosen core: relative inside the tree, absolute outside it.

    `Path(value).relative_to(ROOT)` raised ValueError for the two shapes that actually happen —
    a relative `bin/sing-box.exe` handed over by a Windows shell and a core installed outside the
    tree — so `npm run test:py` died before running anything whenever PROXMAN_SING_BOX was set.
    """
    path = Path(value)
    root = Path(root or ROOT)
    absolute = path if path.is_absolute() else root / path
    try:
        return str(absolute.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def suite_environment(root=None, environ=None) -> dict:
    """The environment for the suite, with the bundled core wired into the WireGuard fixture."""
    env = dict(os.environ if environ is None else environ)
    core = bundled_core(root)
    if core is not None and 'PROXMAN_SING_BOX' not in env:
        env['PROXMAN_SING_BOX'] = str(core)
    return env


def ensure_venv() -> Path:
    python = interpreter()
    if not python.exists():
        print(f'creating {VENV.name} …', flush=True)
        venv.EnvBuilder(with_pip=True, clear=False).create(VENV)
    if not MARKER.exists():
        requirements = ROOT / 'requirements-dev.txt'
        if requirements.exists():
            subprocess.run([str(python), '-m', 'pip', 'install', '-q', '-r', str(requirements)], check=True)
        else:
            subprocess.run([str(python), '-m', 'pip', 'install', '-q', 'hypothesis'], check=True)
        MARKER.write_text('ok\n')
    return python


def main() -> int:
    python = ensure_venv()
    # Prove the dependency is really there before claiming a green run.
    probe = subprocess.run([str(python), '-c', 'import hypothesis'], capture_output=True, text=True, timeout=60)
    if probe.returncode:
        print('hypothesis is still missing from the dev venv; refusing to report a pass.', file=sys.stderr)
        return 2
    env = suite_environment()
    if env.get('PROXMAN_SING_BOX'):
        print(f'WireGuard fixture core: {core_label(env["PROXMAN_SING_BOX"])}', flush=True)
    else:
        names = ' or '.join(str(path.relative_to(ROOT)) for path in core_candidates())
        print(f'{names} cannot run here; test_core keeps its skip reason (no WireGuard transport '
              'is proven on this host).', file=sys.stderr)
    args = sys.argv[1:] or ['discover', '-s', 'tests', '-p', 'test_*.py']
    if args and args[0] not in {'discover', 'tests', '-'} and not args[0].startswith('tests.'):
        args = ['discover', '-s', 'tests', '-p', 'test_*.py', *args]
    return subprocess.run([str(python), '-m', 'unittest', *args], cwd=ROOT, env=env).returncode


if __name__ == '__main__':
    raise SystemExit(main())
