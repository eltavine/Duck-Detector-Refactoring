#!/usr/bin/env python3
# Copyright 2026 Duck Apps Contributor
# If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
# SPDX-License-Identifier: Apache-2.0
"""Exercise immutable Nightly planning, publication and the actual workflow manifest builder."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
from subprocess import CompletedProcess, run
import tempfile
import textwrap
import unittest
from unittest.mock import patch

import nightly_release as release

SHA = 'a' * 40
TAG = 'nightly-2026-10-18-aaaaaaaa'
REPO = 'example/repository'


def complete(draft, release_id=101):
    return {'id': release_id, 'tag_name': TAG, 'draft': draft, 'immutable': not draft, 'prerelease': True, 'assets': [
        {'name': name, 'state': 'uploaded', 'size': 1, 'browser_download_url': f'https://github.com/{REPO}/releases/download/{TAG}/{name}'} for name in ['build.apk', 'sdk.aar', 'update.json']]}


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        mock = patch.object(release, 'require_channel')
        mock.start()
        self.addCleanup(mock.stop)

    def test_utc_tag_and_invalid_inputs(self):
        self.assertEqual(TAG, release.nightly_tag('2026-10-19T01:00:00+08:00', SHA))
        for stamp, sha in [('2026-02-30T00:00:00Z', SHA), ('2026-10-18T00:00:00', SHA),
                           ('2026-10-18T00:00:00Z', 'a' * 8)]:
            with self.assertRaises(ValueError):
                release.nightly_tag(stamp, sha)

    def test_existing_public_release_is_never_replaced(self):
        calls = []
        def api(*args, **kwargs):
            calls.append(args)
            if '/git/ref/' in args[1]:
                return {'object': {'type': 'commit', 'sha': SHA}}
            return complete(False)
        with patch.object(release, 'gh', side_effect=api):
            self.assertEqual((TAG, False), release.prepare(REPO, SHA, '2026-10-18T00:00:00Z'))
        self.assertTrue(all(call[0] == 'api' and '-X' not in call for call in calls))

    def test_unpublished_draft_can_be_rebuilt_without_deleting_its_tag(self):
        calls = []
        def api(*args, **kwargs):
            calls.append(args)
            if args[0] != 'api':
                return None
            if '/git/ref/' in args[1]:
                return {'object': {'type': 'commit', 'sha': SHA}}
            if f'releases/tags/{TAG}' in args[1]:
                return None
            if '--paginate' in args:
                return [[complete(True, release_id=466559719)]]
            return None
        with patch.object(release, 'gh', side_effect=api):
            self.assertEqual((TAG, True), release.prepare(REPO, SHA, '2026-10-18T00:00:00Z'))
        self.assertIn(('api', '-X', 'DELETE', f'repos/{REPO}/releases/466559719'), calls)
        self.assertFalse(any('--cleanup-tag' in call or 'force=true' in call or '/git/refs/' in str(call) for call in calls))

    def test_multiple_unpublished_drafts_are_deleted_by_id_without_deadlocking_retries(self):
        calls = []
        drafts = [complete(True, release_id=466559719), complete(True, release_id=466560014)]
        def api(*args, **kwargs):
            calls.append(args)
            if '/git/ref/' in args[1]:
                return {'object': {'type': 'commit', 'sha': SHA}}
            if f'releases/tags/{TAG}' in args[1]:
                return None
            if '--paginate' in args:
                return [drafts]
            return None
        with patch.object(release, 'gh', side_effect=api):
            self.assertEqual((TAG, True), release.prepare(REPO, SHA, '2026-10-18T00:00:00Z'))
        self.assertIn(('api', '-X', 'DELETE', f'repos/{REPO}/releases/466559719'), calls)
        self.assertIn(('api', '-X', 'DELETE', f'repos/{REPO}/releases/466560014'), calls)

    def test_mixed_public_and_draft_releases_still_fail_closed(self):
        mixed = [complete(False, release_id=101), complete(True, release_id=102)]
        with patch.object(release, 'verify_ref'), \
                patch.object(release, 'gh', side_effect=[None, [mixed]]):
            with self.assertRaisesRegex(ValueError, 'Multiple releases'):
                release.prepare(REPO, SHA, '2026-10-18T00:00:00Z')

    def test_an_existing_tag_for_another_full_sha_fails_before_mutation(self):
        with patch.object(release, 'gh', return_value={'object': {'type': 'commit', 'sha': 'b' * 40}}) as api:
            with self.assertRaises(ValueError):
                release.prepare(REPO, SHA, '2026-10-18T00:00:00Z')
        self.assertEqual(1, api.call_count)

    def test_incomplete_public_release_is_not_overwritten(self):
        broken = complete(False)
        broken['assets'].pop()
        with patch.object(release, 'verify_ref'), patch.object(release, 'gh', return_value=broken) as api:
            with self.assertRaises(ValueError):
                release.prepare(REPO, SHA, '2026-10-18T00:00:00Z')
        self.assertEqual(1, api.call_count)

    def test_publish_requires_complete_draft_and_keeps_prerelease_status(self):
        state = complete(True)
        calls = []
        def api(*args, **kwargs):
            calls.append(args)
            if args[:2] == ('release', 'edit'):
                state['draft'] = False
                state['immutable'] = True
                return None
            return deepcopy(state)
        with patch.object(release, 'verify_ref'), patch.object(release, 'gh', side_effect=api):
            release.publish(REPO, SHA, TAG)
        self.assertIn(('release', 'edit', TAG, '--draft=false', '--prerelease', '--latest=false', '--repo', REPO), calls)
        with patch.object(release, 'verify_ref'), patch.object(release, 'gh', return_value=complete(False)) as api:
            with self.assertRaises(ValueError):
                release.publish(REPO, SHA, TAG)
        self.assertEqual(1, api.call_count)

    def test_publish_by_release_id_patches_exact_draft_without_tag_lookup(self):
        state = complete(True, release_id=777)
        calls = []
        def api(*args, **kwargs):
            calls.append(args)
            if args[:3] == ('api', '-X', 'PATCH'):
                state['draft'] = False
                state['immutable'] = True
                return deepcopy(state)
            if '--paginate' in args:
                return [deepcopy(state['assets'])]
            return deepcopy(state)
        with patch.object(release, 'verify_ref'), patch.object(release, 'gh', side_effect=api):
            release.publish(REPO, SHA, TAG, release_id=777)
        self.assertIn(('api', '-X', 'PATCH', f'repos/{REPO}/releases/777',
                       '-F', 'draft=false', '-F', 'prerelease=true', '-f', 'make_latest=false'), calls)
        # Mismatched published release ID must fail closed.
        state_mismatch = complete(True, release_id=777)
        def api_mismatch(*args, **kwargs):
            if args[:3] == ('api', '-X', 'PATCH'):
                state_mismatch['draft'] = False
                state_mismatch['immutable'] = True
                return deepcopy(state_mismatch)
            if '--paginate' in args:
                return [deepcopy(state_mismatch['assets'])]
            if f'releases/tags/{TAG}' in args[1]:
                wrong = deepcopy(state_mismatch)
                wrong['id'] = 888
                return wrong
            return deepcopy(state_mismatch)
        with patch.object(release, 'verify_ref'), patch.object(release, 'gh', side_effect=api_mismatch):
            with self.assertRaisesRegex(ValueError, 'ID differs'):
                release.publish(REPO, SHA, TAG, release_id=777)

    def test_mutable_public_archive_cannot_be_reused(self):
        state = complete(False)
        state['immutable'] = False
        with patch.object(release, 'verify_ref'), patch.object(release, 'gh', return_value=state):
            with self.assertRaisesRegex(ValueError, 'must be immutable'):
                release.prepare(REPO, SHA, '2026-10-18T00:00:00Z')

    def test_publishing_without_repository_immutability_fails_closed(self):
        state = complete(True)
        def api(*args, **kwargs):
            if args[:2] == ('release', 'edit'):
                state['draft'] = False
                return None
            return deepcopy(state)
        with patch.object(release, 'verify_ref'), patch.object(release, 'gh', side_effect=api):
            with self.assertRaisesRegex(ValueError, 'must be immutable'):
                release.publish(REPO, SHA, TAG)

    def test_by_tag_404_falls_back_to_paginated_drafts(self):
        draft = complete(True)
        with patch.object(release, 'gh', side_effect=[None, [[], [draft]]]) as api:
            self.assertEqual(draft, release.find_release(REPO, TAG))
        self.assertEqual(('api', '--paginate', '--slurp', f'repos/{REPO}/releases?per_page=100'), api.call_args.args)

    def test_extract_uploaded_asset_ids_requires_exact_three_uploaded_assets(self):
        apk, aar, manifest = Path('build.apk'), Path('sdk.aar'), Path('update.json')
        uploaded = [
            {'id': 30, 'name': 'update.json', 'state': 'uploaded'},
            {'id': 10, 'name': 'build.apk', 'state': 'uploaded'},
            {'id': 20, 'name': 'sdk.aar', 'state': 'uploaded'},
        ]
        self.assertEqual([10, 20, 30], release.extract_uploaded_asset_ids(uploaded, apk, aar, manifest))
        with self.assertRaises(ValueError):
            release.extract_uploaded_asset_ids(uploaded[:2], apk, aar, manifest)
        bad_state = deepcopy(uploaded)
        bad_state[0]['state'] = 'starter'
        with self.assertRaises(ValueError):
            release.extract_uploaded_asset_ids(bad_state, apk, aar, manifest)

    def test_draft_verification_binds_ids_and_bytes_while_browser_urls_change(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            paths = [directory / 'build.apk', directory / 'sdk.aar', directory / 'update.json']
            manifest = {'schemaVersion': 1, 'channel': 'nightly', 'branch': 'master', 'releaseTag': TAG,
                        'versionName': 'fixture', 'versionCode': 500, 'builtAtUtc': '2026-10-18T00:00:00Z', 'commit': {'sha': SHA}}
            for key, path in zip(['apk', 'sdk'], paths):
                path.write_bytes(key.encode())
                manifest[key] = {'name': path.name, 'sizeBytes': path.stat().st_size,
                                 'sha256': release.digest(path), 'downloadUrl': release.canonical_asset_url(REPO, TAG, path.name)}
            paths[2].write_text(json.dumps(manifest))
            state = complete(True)
            state['id'] = 10
            for asset, path, asset_id in zip(state['assets'], paths, [1, 2, 3]):
                asset.update(id=asset_id, size=path.stat().st_size, digest='sha256:' + release.digest(path),
                             browser_download_url=f'https://github.com/{REPO}/releases/download/untagged-after-edit/{path.name}')
            def api(*args, **kwargs):
                return [deepcopy(state['assets'])] if '--paginate' in args else deepcopy(state)
            def binary(repo, asset_id, path):
                path.write_bytes(paths[asset_id - 1].read_bytes())
            with patch.object(release, 'verify_ref'), patch.object(release, 'gh', side_effect=api), \
                    patch.object(release, 'download_asset', side_effect=binary):
                release.verify_draft(REPO, SHA, TAG, 10, [1, 2, 3], paths[2], paths[0], paths[1])
                with self.assertRaisesRegex(ValueError, 'IDs differ'):
                    release.verify_draft(REPO, SHA, TAG, 10, [1, 2, 99], paths[2], paths[0], paths[1])
                with patch.object(release, 'download_asset', side_effect=lambda repo, asset_id, path: path.write_bytes(b'bad')):
                    with self.assertRaisesRegex(ValueError, 'differs from'):
                        release.verify_draft(REPO, SHA, TAG, 10, [1, 2, 3], paths[2], paths[0], paths[1])

    def test_permanent_urls_are_derived_without_using_a_draft_browser_url(self):
        self.assertEqual(f'https://github.com/{REPO}/releases/download/{TAG}/build.apk',
                         release.canonical_asset_url(REPO, TAG, 'build.apk'))
        with self.assertRaises(ValueError):
            release.canonical_asset_url(REPO, TAG, '../outside.apk')

    def test_only_404_is_treated_as_an_absent_release(self):
        with patch.object(release.subprocess, 'run', return_value=CompletedProcess([], 1, '', 'failed (HTTP 404)')):
            self.assertIsNone(release.gh('api', 'missing', missing_ok=True))
        with patch.object(release.subprocess, 'run', return_value=CompletedProcess([], 1, '', 'network unavailable')):
            with self.assertRaises(RuntimeError):
                release.gh('api', 'missing', missing_ok=True)

    def test_real_workflow_uploads_all_nightly_assets_to_one_draft_and_pins_manifest(self):
        workflow = (Path(__file__).resolve().parents[1] / 'workflows/build.yml').read_text()
        self.assertEqual(1, workflow.count('softprops/action-gh-release@'))
        self.assertLess(workflow.index('Prepare Nightly update manifest'),
                        workflow.index('softprops/action-gh-release@'))
        self.assertIn('RELEASE_ID: ${{ steps.nightly_release.outputs.id }}', workflow)
        step = workflow.split('      - name: Prepare Nightly update manifest', 1)[1]
        source = textwrap.dedent(step.split("          python3 - <<'PY'\n", 1)[1].split('\n          PY', 1)[0])
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            def git(*args):
                return run(['git', *args], cwd=directory, check=True, text=True, capture_output=True).stdout.strip()
            git('init', '-q')
            git('-c', 'user.name=Release Fixture', '-c', 'user.email=fixture@example.invalid',
                'commit', '--allow-empty', '-qm', 'Release fixture')
            sha = git('rev-parse', 'HEAD')
            tag = release.nightly_tag('2026-10-18T00:00:00Z', sha)
            paths = []
            digests = []
            for number, name in enumerate(['build.apk', 'sdk.aar'], 1):
                path = directory / name
                path.write_bytes(f'artifact {number}'.encode())
                paths.append(path)
                digests.append(hashlib.sha256(path.read_bytes()).hexdigest())
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent), APK_PATH=str(paths[0]), AAR_PATH=str(paths[1]), GITHUB_REPOSITORY=REPO,
                       GITHUB_OUTPUT=str(directory / 'outputs'), NIGHTLY_TAG=tag,
                       VERSION_NAME='2026.10.18-test', VERSION_CODE='500', NIGHTLY_MANIFEST_BRANCH='main',
                       BUILD_TIME_ISO='2026-10-18T00:00:00Z')
            result = run(['python3', '-c', source], cwd=directory, env=env, capture_output=True, text=True)
            self.assertEqual(0, result.returncode, result.stderr)
            manifest = json.loads((directory / 'update.json').read_text())
            self.assertEqual(tag, manifest['releaseTag'])
            self.assertEqual(sha, manifest['commit']['sha'])
            self.assertEqual(f'https://github.com/{REPO}/releases/download/{tag}/build.apk', manifest['apk']['downloadUrl'])
            self.assertEqual(f'https://github.com/{REPO}/releases/download/{tag}/sdk.aar', manifest['sdk']['downloadUrl'])
            self.assertEqual(digests[0], manifest['apk']['sha256'])
            self.assertEqual(digests[1], manifest['sdk']['sha256'])


if __name__ == '__main__':
    unittest.main()
