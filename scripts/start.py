#!/usr/bin/env python3
import shutil
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / 'companion'))
import proxman

def bundled_core():
    return root / 'bin' / ('sing-box.exe' if sys.platform == 'win32' else 'sing-box')

if __name__ == '__main__':
    local = bundled_core()
    core = str(local) if local.is_file() else shutil.which('sing-box')
    arguments = ['serve'] + (['--sing-box', core] if core else []) + sys.argv[1:]
    proxman.main(arguments)
