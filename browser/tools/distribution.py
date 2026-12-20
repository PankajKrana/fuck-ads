#!/usr/bin/env python3
"""Offline extension assembly, validation, and opt-in manual signing."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import struct
import sys
import tempfile
import zipfile

TARGETS = ('chromium', 'firefox')
RESOURCES = ('1x1.gif', '2x2.png', 'analytics.js', 'apstag.js', 'beacon.js',
             'ga.js', 'gpt.js', 'gtm.js', 'noop.css', 'noop.html', 'noop.js', 'noop.txt')
ASSETS = {'background.js', 'content.js', 'procedural.js', 'popup.html', 'popup.js',
          'popup.css', 'scriptlets.js', 'debounce.js', 'cosmetic-css.js'}
ALLOWED = ASSETS | {'resources/' + name for name in RESOURCES} | {
    f'icons/{size}.png' for size in (16, 32, 48, 128)}


def constant(source, name):
    match = re.search(r'pub const ' + name + r': &str = "([^"]+)";', source)
    if not match:
        raise ValueError('native host contract missing')
    return match[1]


def validate(root):
    browser = root / 'browser'
    common = browser / 'common'
    if common.is_symlink():
        raise ValueError('symlink common input')
    files = {}
    for path in sorted(common.rglob('*')):
        if path.is_symlink():
            raise ValueError('symlink in package input')
        if path.is_file():
            name = path.relative_to(common).as_posix()
            if any(part.startswith('.') for part in Path(name).parts):
                raise ValueError('hidden file in package input')
            if name not in ALLOWED:
                raise ValueError('unexpected file in package input. Review the explicit asset allowlist.')
            files[name] = path.read_bytes()
    host = (root / 'crates/fuck-ads-platform/src/browser.rs').read_text()
    background = files.get('background.js', b'').decode()
    if not re.search(r'const HOST = [\'"]' + re.escape(constant(host, 'NATIVE_HOST_NAME')) + r'[\'"];', background):
        raise ValueError('native host name mismatch')
    cargo = (root / 'Cargo.toml').read_text()
    version = re.search(r'\[workspace.package\]\s*version\s*=\s*"([^"]+)"', cargo)
    if not version:
        raise ValueError('workspace version missing')
    for resource in RESOURCES:
        if 'resources/' + resource not in files:
            raise ValueError('missing redirect resource')
    packages = {}
    for target in TARGETS:
        manifest_path = browser / target / 'manifest.json'
        if manifest_path.is_symlink():
            raise ValueError('symlink manifest')
        raw = manifest_path.read_bytes()
        m = json.loads(raw)
        if m.get('manifest_version') != 3 or m.get('version') != version[1]:
            raise ValueError('manifest version mismatch')
        if target == 'firefox':
            gecko = m['browser_specific_settings']['gecko']
            if gecko['id'] != constant(host, 'FIREFOX_EXTENSION_ID'):
                raise ValueError('Firefox native extension ID mismatch')
            if gecko['strict_min_version'] != '128.0':
                raise ValueError('Firefox compatibility floor mismatch')
        else:
            digest = hashlib.sha256(base64.b64decode(m['key'], validate=True)).digest()[:16].hex()
            extension_id = ''.join(chr(ord('a') + int(n, 16)) for n in digest)
            if extension_id != constant(host, 'CHROMIUM_EXTENSION_ID'):
                raise ValueError('Chromium native extension ID mismatch')
            if m['minimum_chrome_version'] != '120':
                raise ValueError('Chromium compatibility floor mismatch')
        required = set(m.get('icons', {}).values())
        bg = m.get('background', {})
        required.update(bg.get('scripts', []))
        if bg.get('service_worker'):
            required.add(bg['service_worker'])
        for script in m.get('content_scripts', []):
            required.update(script.get('js', []))
            required.update(script.get('css', []))
        action = m.get('action', {})
        if action.get('default_popup'):
            required.add(action['default_popup'])
        icons = action.get('default_icon', {})
        required.update(icons.values() if isinstance(icons, dict) else [icons])
        required.update(('scriptlets.js', 'debounce.js', 'popup.js', 'popup.css'))
        for group in m.get('web_accessible_resources', []):
            for pattern in group['resources']:
                if not any(PurePosixPath(name).match(pattern) for name in files):
                    raise ValueError('missing web accessible asset')
        for name, data in files.items():
            if name.endswith('.js'):
                for call in re.findall(r'\bimportScripts\(([^)]*)\)', data.decode()):
                    for dependency in re.findall(r'[\'"]([^\'"]+)[\'"]', call):
                        required.add((PurePosixPath(name).parent / dependency).as_posix())
            if name.endswith('.html'):
                required.update(re.findall(r'(?:src|href)=[\'"]([^\'"]+)', data.decode()))
        for asset in required:
            if asset not in files:
                raise ValueError('missing or unsafe required asset')
            if asset.endswith('.png'):
                data = files[asset]
                if len(data) < 33 or data[:8] != b'\x89PNG\r\n\x1a\n' or data[12:16] != b'IHDR':
                    raise ValueError('invalid PNG asset')
                if asset.startswith('icons/') and Path(asset).stem.isdecimal():
                    size = int(Path(asset).stem)
                    if struct.unpack('>II', data[16:24]) != (size, size):
                        raise ValueError('PNG icon dimensions mismatch')
        packages[target] = {**files, 'manifest.json': raw}
    return packages


def build(root):
    packages = validate(root)
    destination = root / 'browser/dist'
    if destination.is_symlink():
        raise ValueError('symlink output directory')
    with tempfile.TemporaryDirectory(prefix='extension-build-', dir=root / 'browser') as temp:
        stage = Path(temp)
        for target, files in packages.items():
            with zipfile.ZipFile(stage / f'fuck-ads-{target}.zip', 'w', compression=zipfile.ZIP_STORED) as archive:
                for name, data in sorted(files.items()):
                    out = stage / target / name
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(data)
                    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                    info.create_system = 3
                    info.external_attr = 0o100644 << 16
                    archive.writestr(info, data)
        # Replace only build-owned outputs. Never delete unrelated signed artifacts.
        destination.mkdir(exist_ok=True)
        for target in TARGETS:
            out = destination / target
            if out.is_symlink():
                raise ValueError('symlink output target')
            if out.exists():
                shutil.rmtree(out)
            shutil.move(str(stage / target), out)
            archive = destination / f'fuck-ads-{target}.zip'
            if archive.is_symlink():
                raise ValueError('symlink output archive')
            os.replace(stage / archive.name, archive)
    print('Validated offline packages: browser/dist (unsigned)')


def sign(root, execute=False):
    packages = validate(root)
    if not execute:
        print('Dry run: validated Firefox inputs. No signing or network access. Use --execute to request unlisted signing.')
        return
    # Read only documented variables, and only after explicit execution approval.
    credentials = {name: os.environ.get(name, '') for name in ('WEB_EXT_API_KEY', 'WEB_EXT_API_SECRET')}
    if not all(credentials.values()):
        raise ValueError('signing requires environment credentials WEB_EXT_API_KEY and WEB_EXT_API_SECRET')
    env = {key: value for key, value in os.environ.items() if not key.startswith('WEB_EXT_')}
    env.update(credentials)
    # Isolated source and working directories avoid config discovery and source changes.
    with tempfile.TemporaryDirectory(prefix='firefox-sign-') as temp:
        source = Path(temp) / 'source'
        source.mkdir()
        for name, data in packages['firefox'].items():
            out = source / name
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
        artifacts = root / 'browser/dist/firefox-signed'
        if artifacts.is_symlink() or artifacts.parent.is_symlink():
            raise ValueError('symlink signing output')
        artifacts.mkdir(parents=True, exist_ok=True)
        try:
            result = subprocess.run(
                ['web-ext', 'sign', '--channel=unlisted', '--no-config-discovery', '--no-input',
                 '--source-dir', str(source), '--artifacts-dir', str(artifacts)],
                cwd=temp, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        except OSError:
            raise ValueError('could not start installed web-ext') from None
        if result.returncode:
            raise ValueError('web-ext signing failed. Output suppressed to protect credentials.')
    print('Unlisted signing completed. Review browser/dist/firefox-signed before self-distribution.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('build', 'validate', 'sign-firefox'))
    parser.add_argument('--execute', action='store_true', help='allow signing network access (sign-firefox only)')
    args = parser.parse_args()
    if args.execute and args.command != 'sign-firefox':
        parser.error('--execute is only valid for sign-firefox')
    root = Path(__file__).resolve().parents[2]
    try:
        if args.command == 'build':
            build(root)
        elif args.command == 'validate':
            validate(root)
            print('Extension inputs validated offline')
        else:
            sign(root, args.execute)
    except (ValueError, OSError, KeyError, TypeError) as error:
        # Never dump manifest values, environment, subprocess arguments or tracebacks.
        print('Distribution operation failed: ' + (str(error) if isinstance(error, ValueError) and not isinstance(error, json.JSONDecodeError) else 'invalid or missing package input'), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
