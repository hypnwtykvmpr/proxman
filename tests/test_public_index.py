"""Release privacy and launcher modes must be checked in the actual public Git index."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from zlib import crc32


PROJECT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('packager', PROJECT / 'scripts' / 'package.py')
packager = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packager)


class PublicIndexTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / 'public'
        packager.stage_public_source(self.root)
        self.git('-c', 'init.templateDir=', 'init', '--quiet')
        self.git('-c', 'core.autocrlf=false', 'add', '--force', '--all')
        launchers = [file.as_posix() for _, file in packager.authored_files(include_qa=True)
                     if file.suffix in {'.sh', '.command'}]
        self.git('update-index', '--chmod=+x', '--', *launchers)

    def git(self, *args):
        subprocess.run(['git', *args], cwd=self.root, check=True, capture_output=True, timeout=20)

    def test_public_check_detects_extra_files_without_printing_their_names(self):
        with patch.object(packager, 'ROOT', self.root):
            packager.verify_public_index()
            marker = self.root / 'internal-review.txt'
            marker.write_text('Test fixture only', encoding='utf-8')
            self.git('add', marker.name)
            with self.assertRaisesRegex(ValueError, 'Unexpected file count: 1') as caught:
                packager.verify_public_index()
            self.assertNotIn(marker.name, str(caught.exception))

    def test_public_check_detects_a_missing_or_nonexecutable_launcher(self):
        launcher = 'setup-proxman.sh'
        with patch.object(packager, 'ROOT', self.root):
            self.git('update-index', '--chmod=-x', '--', launcher)
            with self.assertRaisesRegex(ValueError, r'Incorrect file modes: .*setup-proxman\.sh'):
                packager.verify_public_index()
            self.git('rm', '--cached', '-f', '--', launcher)
            with self.assertRaisesRegex(ValueError, r'Missing: .*setup-proxman\.sh'):
                packager.verify_public_index()

    def test_public_check_does_not_confuse_the_worktree_with_staged_content(self):
        source = self.root / 'README.md'
        original = source.read_bytes()
        source.write_bytes(original + b'\nInternal staging fixture.\n')
        self.git('add', source.name)
        source.write_bytes(original)
        with patch.object(packager, 'ROOT', self.root):
            with self.assertRaisesRegex(ValueError, 'worktree differs from the public Git index'):
                packager.verify_public_index()

    def test_staged_icons_are_used_by_the_toolbar_and_extension_listing(self):
        manifest = json.loads((self.root / 'extension' / 'manifest.json').read_text(encoding='utf-8'))
        icons = {str(size): f'icons/shield-gate-{size}.png' for size in (16, 32, 48, 128)}
        self.assertEqual(manifest['icons'], icons)
        self.assertEqual(manifest['action']['default_icon'], icons)
        for size, name in icons.items():
            path = self.root / 'extension' / name
            data = path.read_bytes()
            self.assertEqual(struct.unpack_from('>II', data, 16), (int(size), int(size)))
            self.assertEqual(packager.checked_content(path, Path(name)), data)

    def test_public_source_refuses_icon_metadata_and_missing_references(self):
        with patch.object(packager, 'ROOT', self.root):
            manifest = self.root / 'extension' / 'manifest.json'
            contents = json.loads(manifest.read_text(encoding='utf-8'))
            name = contents['icons']['16']
            icon = self.root / 'extension' / name
            original = icon.read_bytes()
            metadata = b'tEXtComment\x00local metadata fixture'
            chunk = struct.pack('>I', len(metadata) - 4) + metadata + struct.pack('>I', crc32(metadata))
            icon.write_bytes(original[:-12] + chunk + original[-12:])
            with self.assertRaisesRegex(ValueError, 'unexpected PNG chunk'):
                packager.checked_content(icon, Path('extension') / name)
            icon.write_bytes(original)
            contents['action']['default_icon']['16'] = 'icons/forgotten.png'
            manifest.write_text(json.dumps(contents), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'icons/forgotten.png'):
                packager.validate_manifest(packager.authored_files())
