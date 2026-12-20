import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import struct
import zlib
import tempfile
import unittest
import zipfile
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('distribution', HERE / 'distribution.py')


class DistributionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copytree(HERE.parent / 'common', self.root / 'browser/common')
        for target in ('chromium', 'firefox'):
            shutil.copytree(HERE.parent / target, self.root / 'browser' / target)
        shutil.copytree(HERE.parent.parent / 'crates/fuck-ads-platform/src', self.root / 'crates/fuck-ads-platform/src')
        shutil.copy(HERE.parent.parent / 'Cargo.toml', self.root)
        # The coordinator owns real icons. Generate correctly sized fixture PNGs.
        def chunk(kind, data):
            return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
        for size in (16, 32, 48, 128):
            png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress((b'\0' + b'\0\0\0\xff' * size) * size)) + chunk(b'IEND', b'')
            p = self.root / f'browser/common/icons/{size}.png'
            p.parent.mkdir(exist_ok=True)
            p.write_bytes(png)
        self.d = importlib.util.module_from_spec(SPEC)
        SPEC.loader.exec_module(self.d)

    def test_reproducible_rooted_zip(self):
        self.d.build(self.root)
        first = {target: (self.root / f'browser/dist/fuck-ads-{target}.zip').read_bytes() for target in ('chromium', 'firefox')}
        os.utime(self.root / 'browser/common/content.js', (100000, 100000))
        os.chmod(self.root / 'browser/common/content.js', 0o700)
        self.d.build(self.root)
        for target in ('chromium', 'firefox'):
            self.assertEqual(first[target], (self.root / f'browser/dist/fuck-ads-{target}.zip').read_bytes())
        with zipfile.ZipFile(self.root / 'browser/dist/fuck-ads-chromium.zip') as z:
            self.assertIn('manifest.json', z.namelist())
            self.assertEqual(z.namelist(), sorted(z.namelist()))

    def test_build_preserves_unrelated_signing_outputs(self):
        sentinel = self.root / 'browser/dist/firefox-signed/reviewed-artifact.txt'
        sentinel.parent.mkdir(parents=True)
        sentinel.write_text('fixture only, not a signed artifact')
        self.d.build(self.root)
        self.assertEqual(sentinel.read_text(), 'fixture only, not a signed artifact')

    def test_validation_failure_preserves_prior_build(self):
        self.d.build(self.root)
        archive = self.root / 'browser/dist/fuck-ads-firefox.zip'
        original = archive.read_bytes()
        (self.root / 'browser/common/resources/noop.js').unlink()
        with self.assertRaisesRegex(ValueError, 'resource'):
            self.d.build(self.root)
        self.assertEqual(archive.read_bytes(), original)

    def test_missing_asset_rejected_before_output(self):
        (self.root / 'browser/common/content.js').unlink()
        with self.assertRaisesRegex(ValueError, 'asset'):
            self.d.build(self.root)
        self.assertFalse((self.root / 'browser/dist').exists())

    def test_version_mismatch(self):
        p = self.root / 'browser/firefox/manifest.json'
        m = json.loads(p.read_text())
        m['version'] = '99.0'
        p.write_text(json.dumps(m))
        with self.assertRaisesRegex(ValueError, 'version'):
            self.d.build(self.root)

    def test_native_id_mismatch(self):
        p = self.root / 'browser/firefox/manifest.json'
        m = json.loads(p.read_text())
        m['browser_specific_settings']['gecko']['id'] = 'other@example.org'
        p.write_text(json.dumps(m))
        with self.assertRaisesRegex(ValueError, 'native'):
            self.d.build(self.root)

    def test_rejects_manifest_and_native_contract_failures(self):
        mutations = (
            ('chromium', lambda m: m.update(manifest_version=2), 'version'),
            ('chromium', lambda m: m.update(key='YWJj'), 'native'),
            ('chromium', lambda m: m.update(minimum_chrome_version='119'), 'floor'),
            ('firefox', lambda m: m['browser_specific_settings']['gecko'].update(strict_min_version='127.0'), 'floor'),
            ('chromium', lambda m: m['content_scripts'][0]['js'].append('../outside.js'), 'asset'),
        )
        for target, mutate, message in mutations:
            with self.subTest(target=target, message=message):
                path = self.root / f'browser/{target}/manifest.json'
                original = path.read_bytes()
                manifest = json.loads(original)
                mutate(manifest)
                path.write_text(json.dumps(manifest))
                try:
                    with self.assertRaisesRegex(ValueError, message):
                        self.d.build(self.root)
                finally:
                    path.write_bytes(original)

    def test_native_host_name_mismatch(self):
        path = self.root / 'browser/common/background.js'
        path.write_text(path.read_text().replace("const HOST = 'com.fuckads.native'", "const HOST = 'com.other.native'"))
        with self.assertRaisesRegex(ValueError, 'native'):
            self.d.build(self.root)

    def test_missing_imported_script(self):
        path = self.root / 'browser/common/background.js'
        path.write_text(path.read_text() + "\nimportScripts('missing-helper.js');\n")
        with self.assertRaisesRegex(ValueError, 'asset'):
            self.d.build(self.root)

    def test_missing_popup_resource(self):
        (self.root / 'browser/common/popup.css').unlink()
        with self.assertRaisesRegex(ValueError, 'asset'):
            self.d.build(self.root)

    def test_unexpected_file_not_packaged(self):
        (self.root / 'browser/common/developer-notes.txt').write_text('fixture data')
        with self.assertRaisesRegex(ValueError, 'unexpected'):
            self.d.build(self.root)

    def test_symlink_rejected(self):
        (self.root / 'browser/common/leak').symlink_to(self.root / 'Cargo.toml')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.d.build(self.root)

    def test_missing_redirect_resource(self):
        (self.root / 'browser/common/resources/noop.js').unlink()
        with self.assertRaisesRegex(ValueError, 'resource'):
            self.d.build(self.root)

    def test_icon_dimensions_rejected(self):
        icon = self.root / 'browser/common/icons/32.png'
        icon.write_bytes((icon.parent / '16.png').read_bytes())
        with self.assertRaisesRegex(ValueError, 'PNG'):
            self.d.build(self.root)

    def test_sign_rejects_symlink_output_parent(self):
        (self.root / 'browser/dist').symlink_to(self.root, target_is_directory=True)
        with patch.dict(os.environ, {'WEB_EXT_API_KEY': 'dummy', 'WEB_EXT_API_SECRET': 'dummy'}, clear=True), patch.object(self.d.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'symlink'):
                self.d.sign(self.root, execute=True)
            run.assert_not_called()

    def test_sign_failure_is_sanitized(self):
        with patch.dict(os.environ, {'WEB_EXT_API_KEY': 'dummy', 'WEB_EXT_API_SECRET': 'dummy'}, clear=True), patch.object(self.d.subprocess, 'run') as run:
            run.return_value.returncode = 1
            with self.assertRaisesRegex(ValueError, 'Output suppressed'):
                self.d.sign(self.root, execute=True)

    def test_sign_dry_run_never_launches_or_requires_credentials(self):
        with patch.object(self.d.subprocess, 'run') as run, patch.dict(os.environ, {}, clear=True):
            self.d.sign(self.root, execute=False)
            run.assert_not_called()

    def test_sign_execute_requires_credentials(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(self.d.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'credentials'):
                self.d.sign(self.root, execute=True)
            run.assert_not_called()

    def test_sign_explicit_unlisted_no_secret_arguments_or_output(self):
        import contextlib
        import io
        output = io.StringIO()
        env = {'WEB_EXT_API_KEY': 'dummy;$(touch NO)', 'WEB_EXT_API_SECRET': 'dummy-secret', 'WEB_EXT_CHANNEL': 'listed'}
        with patch.dict(os.environ, env, clear=True), patch.object(self.d.subprocess, 'run') as run, contextlib.redirect_stdout(output):
            run.return_value.returncode = 0
            self.d.sign(self.root, execute=True)
            args, kwargs = run.call_args
            self.assertIn('--channel=unlisted', args[0])
            self.assertNotIn('dummy-secret', str(args))
            self.assertFalse(kwargs.get('shell', False))
            self.assertNotIn('WEB_EXT_CHANNEL', kwargs['env'])
            self.assertNotIn('dummy-secret', output.getvalue())
            self.assertEqual(kwargs['stdout'], subprocess.DEVNULL)
            self.assertEqual(kwargs['stderr'], subprocess.DEVNULL)


if __name__ == '__main__':
    unittest.main()
