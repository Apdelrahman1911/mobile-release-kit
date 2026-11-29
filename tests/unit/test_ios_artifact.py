from __future__ import annotations

import hashlib
import os
import plistlib
import tempfile
import types
import unittest
import zipfile
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from unittest.mock import patch

from mobile_release.config import ReleaseVersion
from mobile_release.errors import ValidationError
from mobile_release.ios import (
    SigningValidityInterval,
    _codesign_fingerprint,
    _codesign_leaf_fingerprint,
    _nested_codesign_identities,
    _openssl_certificate_date,
    _profile_validity,
    _validate_nested_bundle_security,
    ipa_signing_evidence,
    validate_ipa,
    validate_ipa_current_signing,
    validate_ipa_structure,
    validate_preparation_signing_time,
)
from mobile_release.reporting import FAILING_STATUSES

from .ios_artifact_helpers import native_image
from .ios_entitlement_helpers import NativeProfileSeam, codesign_certificate_prefix, der_entitlements, modern_profile_bytes


class IosArtifactTests(unittest.TestCase):
    @staticmethod
    def _ipa(path: Path) -> None:
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("Payload/Reader.app/Info.plist", plistlib.dumps({
                "CFBundleIdentifier": "com.example.reader", "CFBundleVersion": "42",
                "CFBundleShortVersionString": "1.2.3", "CFBundleExecutable": "Reader",
            }))
            archive.writestr("Payload/Reader.app/Reader", native_image())
            archive.writestr("Payload/Reader.app/_CodeSignature/CodeResources", b"signature")
            archive.writestr("Payload/Reader.app/embedded.mobileprovision", b"profile")

    @staticmethod
    def _profile(certificate: bytes, *, beta: bool = True) -> dict[str, object]:
        return {
            "Entitlements": {
                "application-identifier": "ABCDE12345.com.example.reader",
                "com.apple.developer.team-identifier": "ABCDE12345",
                "get-task-allow": False,
                "beta-reports-active": beta,
            },
            "TeamIdentifier": ["ABCDE12345"],
            "CreationDate": datetime(2020, 1, 1, tzinfo=timezone.utc),
            "ExpirationDate": datetime(2099, 1, 1, tzinfo=timezone.utc),
            "DeveloperCertificates": [certificate],
            "UUID": "12345678-1234-1234-1234-1234567890AB",
        }

    @staticmethod
    def _signed_entitlements(**overrides: object) -> dict[str, object]:
        value: dict[str, object] = {
            "application-identifier": "ABCDE12345.com.example.reader",
            "com.apple.developer.team-identifier": "ABCDE12345",
            "get-task-allow": False,
        }
        value.update(overrides)
        return value

    def test_standalone_ipa_readers_reject_bytes_outside_the_zip_and_corrupt_members(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            ipa = Path(temporary) / "Reader.ipa"
            self._ipa(ipa)
            original = ipa.read_bytes()
            damaged = {
                "trailing bytes": original + b"extra data",
                "leading bytes": b"extra data" + original,
                "truncated end record": original[:-1],
                "corrupt member": original.replace(b"signature", b"tampering", 1),
            }
            with patch("mobile_release.ios._profile_details") as read_profile:
                for name, data in damaged.items():
                    with self.subTest(name=name):
                        ipa.write_bytes(data)
                        result = validate_ipa(
                            ipa, expected_bundle_id="com.example.reader", expected_team_id="ABCDE12345",
                            expected_fingerprint=None, release=ReleaseVersion("1.2.3", 42), require_tools=True,
                        )
                        self.assertEqual([(row.code, row.status.value) for row in result], [("ios.ipa.structure", "FAIL")])
                        with self.assertRaises(ValidationError):
                            ipa_signing_evidence(ipa)
                        with self.assertRaises(ValidationError):
                            validate_ipa_structure(ipa)
                        self.assertEqual(ipa.read_bytes(), data)
                read_profile.assert_not_called()
            ipa.write_bytes(original)
            validate_ipa_structure(ipa)

    def test_final_ipa_requires_beta_profile_and_actual_signer_membership(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            ipa = Path(temporary) / "Reader.ipa"
            self._ipa(ipa)
            signer_certificate = b"actual signer certificate"
            signer = hashlib.sha256(signer_certificate).hexdigest()
            common = {
                "expected_bundle_id": "com.example.reader",
                "expected_team_id": "ABCDE12345",
                "expected_fingerprint": signer,
                "release": ReleaseVersion("1.2.3", 42),
                "require_tools": True,
            }
            with patch(
                "mobile_release.ios._profile_details",
                return_value=self._profile(signer_certificate, beta=False),
            ), patch(
                "mobile_release.ios._codesign_entitlements",
                return_value=self._signed_entitlements(),
            ), patch("mobile_release.ios._codesign_fingerprint", return_value=signer), patch(
                "mobile_release.ios._nested_codesign_identities", return_value=[]
            ):
                findings = validate_ipa(ipa, **common)
            self.assertTrue(any("TestFlight" in item.message for item in findings))

            with patch(
                "mobile_release.ios._profile_details",
                return_value=self._profile(b"different authorized certificate"),
            ), patch(
                "mobile_release.ios._codesign_entitlements",
                return_value=self._signed_entitlements(),
            ), patch("mobile_release.ios._codesign_fingerprint", return_value=signer), patch(
                "mobile_release.ios._nested_codesign_identities", return_value=[]
            ):
                findings = validate_ipa(ipa, **common)
            self.assertTrue(any("not authorized" in item.message for item in findings))

            with patch(
                "mobile_release.ios._profile_details",
                return_value=self._profile(signer_certificate),
            ), patch(
                "mobile_release.ios._codesign_entitlements",
                return_value=self._signed_entitlements(),
            ), patch("mobile_release.ios._codesign_fingerprint", return_value=signer), patch(
                "mobile_release.ios._nested_codesign_identities", return_value=[]
            ):
                findings = validate_ipa(ipa, **common)
            self.assertFalse(any(item.status in FAILING_STATUSES for item in findings))

    def test_signing_evidence_uses_actual_app_signer_not_first_profile_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            ipa = Path(temporary) / "Reader.ipa"
            self._ipa(ipa)
            signer_certificate = b"actual signer certificate"
            signer = hashlib.sha256(signer_certificate).hexdigest()
            profile = self._profile(b"older certificate")
            profile["DeveloperCertificates"] = [b"older certificate", signer_certificate]
            with patch("mobile_release.ios._profile_details", return_value=profile), patch(
                "mobile_release.ios._codesign_fingerprint", return_value=signer
            ):
                evidence = ipa_signing_evidence(ipa)
            self.assertEqual(evidence["certificateSha256"], signer)

    def test_nested_app_profile_entitlements_and_signer_are_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            extension = Path(temporary) / "ReaderWidget.appex"
            extension.mkdir()
            (extension / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.example.reader.widget"}))
            (extension / "embedded.mobileprovision").write_bytes(b"profile")
            certificate = b"nested signer certificate"
            fingerprint = hashlib.sha256(certificate).hexdigest()
            entitlements = {
                "application-identifier": "ABCDE12345.com.example.reader.widget",
                "com.apple.developer.team-identifier": "ABCDE12345",
                "get-task-allow": False,
                "aps-environment": "production",
            }
            profile = self._profile(certificate)
            profile["Entitlements"]["application-identifier"] = entitlements[
                "application-identifier"
            ]
            profile["Entitlements"]["aps-environment"] = "production"
            with patch(
                "mobile_release.ios._profile_details", return_value=profile
            ):
                _validate_nested_bundle_security(
                    extension,
                    entitlements=entitlements,
                    team_id="ABCDE12345",
                    signer_fingerprint=fingerprint,
                )

                invalid_entitlements = dict(entitlements, **{"get-task-allow": True})
                with self.assertRaisesRegex(ValidationError, "entitlements"):
                    _validate_nested_bundle_security(
                        extension,
                        entitlements=invalid_entitlements,
                        team_id="ABCDE12345",
                        signer_fingerprint=fingerprint,
                    )

                profile["Entitlements"]["aps-environment"] = "development"
                with self.assertRaisesRegex(ValidationError, "production environment"):
                    _validate_nested_bundle_security(
                        extension,
                        entitlements=entitlements,
                        team_id="ABCDE12345",
                        signer_fingerprint=fingerprint,
                    )

    def test_nested_code_inventory_includes_bundles_and_standalone_macho(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app = root / "Reader.app"
            app.mkdir()
            executable = app / "Reader"
            executable.write_bytes(native_image())
            (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "Reader"}))
            helper = app / "Helpers/NoSuffix"
            helper.parent.mkdir()
            helper.write_bytes(native_image("helper"))
            resource = app / "Resources/data.bin"
            resource.parent.mkdir()
            resource.write_bytes(b"data")
            bundle = app / "Assets.bundle"
            (bundle / "_CodeSignature").mkdir(parents=True)
            (bundle / "_CodeSignature/CodeResources").write_bytes(b"signature")

            def fake_codesign(argv: list[str], **_kwargs: object) -> object:
                if "--verify" in argv:
                    self.assertEqual(argv[1:-1], ["--verify", "--all-architectures", "--strict", "--verbose=2"])
                if "--verbose=4" in argv:
                    return type(
                        "Completed",
                        (),
                        {
                            "returncode": 0,
                            "stdout": "",
                            "stderr": "TeamIdentifier=ABCDE12345\n",
                        },
                    )()
                return type(
                    "Completed", (), {"returncode": 0, "stdout": b"", "stderr": b""}
                )()

            with patch("mobile_release.ios.sys", types.SimpleNamespace(platform="darwin")), patch(
                "mobile_release.ios.shutil.which", return_value="/usr/bin/tool"
            ), patch("mobile_release.ios.run_owned", side_effect=fake_codesign), patch(
                "mobile_release.ios._codesign_leaf_fingerprint", return_value="a" * 64
            ):
                identities = _nested_codesign_identities(app, root / "certificates")
            self.assertIsNotNone(identities)
            paths = {item[0] for item in identities or []}
            self.assertIn(executable, paths)
            self.assertIn(helper, paths)
            self.assertIn(bundle, paths)
            self.assertNotIn(resource, paths)

    def test_profile_validity_rejects_missing_malformed_and_noncurrent_bounds(self) -> None:
        now = datetime(2026, 9, 5, 12, tzinfo=timezone.utc)
        good = {"CreationDate": now - timedelta(days=1), "ExpirationDate": now + timedelta(days=1)}
        invalid = [
            {}, {**good, "CreationDate": None}, {**good, "ExpirationDate": "2099-01-01"},
            {**good, "CreationDate": now + timedelta(seconds=1)},
            {**good, "ExpirationDate": now},
            {**good, "ExpirationDate": now - timedelta(seconds=1)},
            {"CreationDate": now + timedelta(days=2), "ExpirationDate": now + timedelta(days=1)},
            {"CreationDate": now, "ExpirationDate": now},
        ]
        with patch("mobile_release.ios._utc_now", return_value=now):
            for profile in invalid:
                with self.subTest(profile=profile), self.assertRaises(ValidationError):
                    _profile_validity(profile)
            self.assertEqual(_profile_validity({**good, "CreationDate": now}).lower_bound, now)

    def test_profile_plist_dates_are_utc_not_runner_local_and_offsets_normalize(self) -> None:
        now = datetime(2026, 9, 5, 12, tzinfo=timezone.utc)
        expected = SigningValidityInterval(now, now + timedelta(hours=1))
        with patch("mobile_release.ios._utc_now", return_value=now):
            naive = _profile_validity({"CreationDate": now.replace(tzinfo=None), "ExpirationDate": (now + timedelta(hours=1)).replace(tzinfo=None)})
            offset = timezone(timedelta(hours=5, minutes=30))
            aware = _profile_validity({"CreationDate": now.astimezone(offset), "ExpirationDate": (now + timedelta(hours=1)).astimezone(offset)})
        self.assertEqual(naive, expected)
        self.assertEqual(aware, expected)
        class UndefinedTimezone(tzinfo):
            def utcoffset(self, _dt):
                return None
        with self.assertRaises(ValidationError):
            _profile_validity({"CreationDate": now.replace(tzinfo=UndefinedTimezone()), "ExpirationDate": expected.upper_bound})

    def test_preparation_observation_requires_exact_real_utc_and_original_interval(self) -> None:
        now = datetime(2026, 9, 5, 12, tzinfo=timezone.utc)
        interval = SigningValidityInterval(now, now + timedelta(seconds=1))
        validate_preparation_signing_time(interval, "2026-09-05T12:00:00Z")
        for value in (
            "2026-09-05T11:59:59Z", "2026-09-05T12:00:01Z", "2026-09-05T12:00:00+00:00",
            "2026-09-05T12:00:00.0Z", "2026-02-30T12:00:00Z", "2026-09-05", None, 1,
        ):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                validate_preparation_signing_time(interval, value)

    def _fake_native_certificate(self, *, before: str, after: str, calls: list) -> object:
        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            if (prefix := codesign_certificate_prefix(argv)) is not None:
                Path(str(prefix) + "0").write_bytes(b"synthetic certificate, never a real signature")
                return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
            if "x509" in argv:
                return types.SimpleNamespace(returncode=0, stdout=f"sha256 Fingerprint={':'.join(['AA'] * 32)}\nnotBefore={before}\nnotAfter={after}\n", stderr="")
            # Deliberately emulate default codesign accepting an expired or
            # postdated leaf certificate. The extracted actual dates must win.
            return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        return run

    def test_successful_codesign_does_not_authorize_expired_or_future_leaf(self) -> None:
        now = datetime(2026, 9, 5, 12, tzinfo=timezone.utc)
        for before, after in (
            ("Sep  1 12:00:00 2026 GMT", "Sep  5 12:00:00 2026 GMT"),
            ("Sep  5 12:00:01 2026 GMT", "Sep  6 12:00:00 2026 GMT"),
            ("Sep  6 12:00:00 2026 GMT", "Sep  5 12:00:00 2026 GMT"),
        ):
            calls = []
            with self.subTest(before=before, after=after), tempfile.TemporaryDirectory() as temporary, patch("mobile_release.ios.sys", types.SimpleNamespace(platform="darwin")), patch("mobile_release.ios.shutil.which", return_value="/usr/bin/tool"), patch("mobile_release.ios._utc_now", return_value=now), patch("mobile_release.ios.run_owned", side_effect=self._fake_native_certificate(before=before, after=after, calls=calls)):
                with self.assertRaises(ValidationError):
                    code = Path(temporary) / "Reader"
                    code.write_bytes(native_image())
                    _codesign_fingerprint(code, Path(temporary))
            self.assertEqual(len(calls), 3)
            self.assertIn("--verify", calls[0][0])
            self.assertIsNotNone(codesign_certificate_prefix(calls[1][0]))
            self.assertIn("-dates", calls[2][0])

    def test_extracted_leaf_interval_is_returned_with_current_lower_boundary_inclusive(self) -> None:
        now = datetime(2026, 9, 5, 12, tzinfo=timezone.utc)
        calls, intervals = [], []
        with tempfile.TemporaryDirectory() as temporary, patch("mobile_release.ios.sys", types.SimpleNamespace(platform="darwin")), patch("mobile_release.ios.shutil.which", return_value="/usr/bin/tool"), patch("mobile_release.ios._utc_now", return_value=now), patch("mobile_release.ios.run_owned", side_effect=self._fake_native_certificate(before="Sep  5 12:00:00 2026 GMT", after="Sep  6 12:00:00 2026 GMT", calls=calls)):
            code = Path(temporary) / "Reader"
            code.write_bytes(native_image())
            self.assertEqual(_codesign_fingerprint(code, Path(temporary), _validity_intervals=intervals), "aa" * 32)
        self.assertEqual(intervals, [SigningValidityInterval(now, now + timedelta(days=1))])

    def test_native_certificate_dates_missing_duplicate_or_ambiguous_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "Reader").write_bytes(native_image())
            for dates in (
                "", "notBefore=Sep  1 12:00:00 2026 GMT\n", "notBefore=bad\nnotAfter=Sep  6 12:00:00 2026 GMT\n",
                "notBefore=Sep  1 12:00:00 2026 GMT\nnotBefore=Sep  1 12:00:00 2026 GMT\nnotAfter=Sep  6 12:00:00 2026 GMT\n",
                "notBefore=Sep  1 12:00:00 2026 GMT\nnotAfter=Sep  6 12:00:00 2026 GMT\nnotAfter=Sep  6 12:00:00 2026 GMT\n",
            ):
                completed = types.SimpleNamespace(returncode=0, stdout=f"sha256 Fingerprint={'AA:' * 31}AA\n{dates}", stderr="")
                calls = []
                def native(argv, **kwargs):
                    calls.append(argv)
                    if (prefix := codesign_certificate_prefix(argv)) is not None:
                        Path(prefix + "0").write_bytes(b"fake leaf")
                        return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
                    return completed
                with self.subTest(dates=dates), patch("mobile_release.ios.run_owned", side_effect=native), self.assertRaises(ValidationError):
                    _codesign_leaf_fingerprint(root / "Reader", root / "leaf")
                self.assertEqual(calls[-1][0], "openssl", "date rejection must inspect the actual newly extracted leaf")
        for date in ("Sep  1 12:00:00 2026", "Sep  1 12:00:00 2026 +00:00", "Feb 30 12:00:00 2026 GMT", "Sep  1 12:00:60 2026 GMT", "SEP  1 12:00:00 2026 GMT"):
            with self.subTest(date=date), self.assertRaises(ValidationError):
                _openssl_certificate_date(date)

    def test_codesign_failure_is_never_ignored_for_historical_or_expires_signatures(self) -> None:
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            return types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"certificate expired and resources may be corrupt")
        with patch("mobile_release.ios.sys", types.SimpleNamespace(platform="darwin")), patch("mobile_release.ios.shutil.which", return_value="/usr/bin/tool"), patch("mobile_release.ios.run_owned", side_effect=run):
            with self.assertRaisesRegex(ValidationError, "codesign rejected"):
                _codesign_fingerprint(Path("Reader.app"), Path("temporary"))
        self.assertEqual(len(calls), 1)

    def test_primary_and_nested_profile_creation_and_expiration_are_required(self) -> None:
        now = datetime(2026, 9, 5, 12, tzinfo=timezone.utc)
        certificate = b"actual signer certificate"
        signer = hashlib.sha256(certificate).hexdigest()
        for field, value in (("CreationDate", None), ("CreationDate", now + timedelta(seconds=1)), ("ExpirationDate", now)):
            with self.subTest(field=field, value=value), tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
                root = Path(temporary)
                ipa = root / "Reader.ipa"
                self._ipa(ipa)
                extension = root / "ReaderWidget.appex"
                extension.mkdir()
                (extension / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.example.reader"}))
                (extension / "embedded.mobileprovision").write_bytes(b"profile")
                profile = self._profile(certificate)
                profile[field] = value
                stack.enter_context(patch("mobile_release.ios._utc_now", return_value=now))
                stack.enter_context(patch("mobile_release.ios._profile_details", return_value=profile))
                native = stack.enter_context(patch("mobile_release.ios._codesign_fingerprint", return_value=signer))
                result = validate_ipa(ipa, expected_bundle_id="com.example.reader", expected_team_id="ABCDE12345", expected_fingerprint=signer, release=ReleaseVersion("1.2.3", 42), require_tools=True)
                self.assertTrue(any(item.status in FAILING_STATUSES for item in result))
                self.assertEqual(native.call_count, 0)
                with self.assertRaises(ValidationError):
                    _validate_nested_bundle_security(extension, entitlements=self._signed_entitlements(), team_id="ABCDE12345", signer_fingerprint=signer)

    def test_current_validation_intersects_all_profile_and_leaf_bounds_and_rechecks_now(self) -> None:
        now = datetime(2026, 9, 5, 12, tzinfo=timezone.utc)
        certificate = b"actual signer certificate"
        signer = hashlib.sha256(certificate).hexdigest()
        leaf = SigningValidityInterval(now - timedelta(days=2), now + timedelta(days=2))
        nested = SigningValidityInterval(now - timedelta(hours=1), now + timedelta(hours=1))
        def primary(_app, _temporary, *, _validity_intervals=None, deadline=None, cancellation=None):
            self.assertIsNotNone(deadline)
            deadline.check()
            _validity_intervals.append(leaf)
            return signer
        def nested_codesign(_app, _temporary, *, _validity_intervals=None, deadline=None, cancellation=None):
            self.assertIsNotNone(cancellation)
            cancellation.check()
            self.assertIsNotNone(deadline)
            deadline.check()
            _validity_intervals.append(nested)
            return []
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            ipa = Path(temporary) / "Reader.ipa"
            self._ipa(ipa)
            stack.enter_context(patch("mobile_release.ios._profile_details", return_value=self._profile(certificate)))
            stack.enter_context(patch("mobile_release.ios._codesign_entitlements", return_value=self._signed_entitlements()))
            stack.enter_context(patch("mobile_release.ios._codesign_fingerprint", side_effect=primary))
            stack.enter_context(patch("mobile_release.ios._nested_codesign_identities", side_effect=nested_codesign))
            with patch("mobile_release.ios._utc_now", return_value=now):
                findings, interval = validate_ipa_current_signing(ipa, expected_bundle_id="com.example.reader", expected_team_id="ABCDE12345", expected_fingerprint=signer, release=ReleaseVersion("1.2.3", 42))
            self.assertFalse(any(item.status in FAILING_STATUSES for item in findings))
            self.assertEqual(interval, nested)
            with patch("mobile_release.ios._utc_now", side_effect=(now, nested.upper_bound)):
                findings, interval = validate_ipa_current_signing(ipa, expected_bundle_id="com.example.reader", expected_team_id="ABCDE12345", expected_fingerprint=signer, release=ReleaseVersion("1.2.3", 42))
            self.assertIsNone(interval)
            self.assertTrue(any(item.status in FAILING_STATUSES for item in findings))

    def test_real_nested_inventory_and_plists_enforce_every_current_date_interval(self) -> None:
        """Mock native cryptography only, not ZIP/plist/inventory/date policy.

        These intentionally unsigned synthetic files prove dispatch/validation
        plumbing, not a real Apple distribution signature or CMS trust chain.
        """
        now = datetime(2026, 9, 5, 12, tzinfo=timezone.utc)
        certificate = b"synthetic public certificate, not an Apple signer"
        fingerprint = hashlib.sha256(certificate).hexdigest()
        secret_names = (
            "GH_TOKEN", "GITHUB_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "ACTIONS_ID_TOKEN_REQUEST_URL", "GOOGLE_APPLICATION_CREDENTIALS",
            "MOBILE_RELEASE_ASC_PRIVATE_KEY_P8_BASE64", "MOBILE_RELEASE_IOS_CERTIFICATE_P12_BASE64",
        )
        for defect in (None, "framework-expired", "framework-future", "extension-expired", "extension-future"):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
                root = Path(temporary)
                ipa = root / "Reader.ipa"
                extracted_leaf_paths = {}
                native_calls = []
                cms_seam = NativeProfileSeam()
                with zipfile.ZipFile(ipa, "w") as archive:
                    for bundle, bundle_id in (
                        ("Payload/Reader.app", "com.example.reader"),
                        ("Payload/Reader.app/PlugIns/Widget.appex", "com.example.reader.widget"),
                    ):
                        name = Path(bundle).stem
                        archive.writestr(bundle + "/Info.plist", plistlib.dumps({
                            "CFBundleIdentifier": bundle_id, "CFBundleExecutable": name,
                            "CFBundleShortVersionString": "1.2.3", "CFBundleVersion": "42",
                        }))
                        archive.writestr(bundle + "/" + name, native_image(name))
                        archive.writestr(bundle + "/_CodeSignature/CodeResources", b"synthetic signature")
                        profile = self._profile(certificate)
                        profile["Entitlements"]["application-identifier"] = f"ABCDE12345.{bundle_id}"
                        lower, upper = now - timedelta(days=1), now + timedelta(days=1)
                        if bundle.endswith(".appex"):
                            lower, upper = now - timedelta(minutes=10), now + timedelta(minutes=10)
                            if defect == "extension-expired":
                                upper = now
                            elif defect == "extension-future":
                                lower = now + timedelta(seconds=1)
                        profile["CreationDate"] = lower.replace(tzinfo=None)
                        profile["ExpirationDate"] = upper.replace(tzinfo=None)
                        archive.writestr(bundle + "/embedded.mobileprovision", modern_profile_bytes(profile))
                    archive.writestr("Payload/Reader.app/Frameworks/ReaderKit.framework/ReaderKit", native_image("framework", file_type=6))
                    archive.writestr("Payload/Reader.app/Frameworks/ReaderKit.framework/Info.plist", plistlib.dumps({"CFBundleExecutable": "ReaderKit"}))
                    archive.writestr("Payload/Reader.app/Frameworks/ReaderKit.framework/_CodeSignature/CodeResources", b"synthetic signature")

                def native(argv, **kwargs):
                    native_calls.append(argv)
                    self.assertFalse(set(secret_names) & kwargs["environ"].keys())
                    if argv[0] == "security":
                        raise AssertionError("decode-only CMS is not profile authority")
                    if "--entitlements" in argv:
                        bundle_id = "com.example.reader.widget" if ".appex" in argv[-1] else "com.example.reader"
                        value = self._signed_entitlements(**{"application-identifier": f"ABCDE12345.{bundle_id}"})
                        if ".framework" in argv[-1]:
                            value = {}
                        return types.SimpleNamespace(returncode=0, stdout=der_entitlements(value) if "--der" in argv else plistlib.dumps(value), stderr=b"")
                    if (prefix := codesign_certificate_prefix(argv)) is not None:
                        leaf = Path(str(prefix) + "0")
                        leaf.write_bytes(certificate)
                        extracted_leaf_paths[str(leaf)] = argv[-1]
                        return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
                    if argv[0] == "openssl":
                        code_path = extracted_leaf_paths[argv[argv.index("-in") + 1]]
                        lower, upper = now - timedelta(hours=1), now + timedelta(hours=1)
                        if ".framework" in code_path:
                            lower, upper = now - timedelta(minutes=1), now + timedelta(seconds=30)
                            if defect == "framework-expired":
                                upper = now
                            elif defect == "framework-future":
                                lower = now + timedelta(seconds=1)
                        before = lower.strftime("%b %d %H:%M:%S %Y GMT")
                        after = upper.strftime("%b %d %H:%M:%S %Y GMT")
                        return types.SimpleNamespace(returncode=0, stdout=f"sha256 Fingerprint={fingerprint}\nnotBefore={before}\nnotAfter={after}\n", stderr="")
                    if "--verbose=4" in argv:
                        return types.SimpleNamespace(returncode=0, stdout="", stderr="TeamIdentifier=ABCDE12345\n")
                    # Successful native verification alone cannot bypass any
                    # profile/leaf validity interval checked by Python.
                    return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

                stack.enter_context(patch.dict(os.environ, {key: "fictional-sensitive-value" for key in secret_names}))
                stack.enter_context(patch("mobile_release.ios.sys", types.SimpleNamespace(platform="darwin")))
                stack.enter_context(patch("mobile_release.ios.shutil.which", return_value="/usr/bin/tool"))
                stack.enter_context(patch("mobile_release.ios._utc_now", return_value=now))
                stack.enter_context(patch("mobile_release.ios.run_owned", side_effect=native))
                stack.enter_context(cms_seam.profile_authentication())
                findings, interval = validate_ipa_current_signing(
                    ipa, expected_bundle_id="com.example.reader", expected_team_id="ABCDE12345",
                    expected_fingerprint=fingerprint, release=ReleaseVersion("1.2.3", 42),
                )
                if defect is None:
                    self.assertFalse(any(item.status in FAILING_STATUSES for item in findings), findings)
                    self.assertEqual(interval, SigningValidityInterval(now - timedelta(minutes=1), now + timedelta(seconds=30)))
                    inspected = set(extracted_leaf_paths.values())
                    for suffix in ("/Reader.app", "/Reader", "/Widget.appex", "/Widget", "/ReaderKit.framework", "/ReaderKit"):
                        self.assertTrue(any(path.endswith(suffix) for path in inspected), suffix)
                    self.assertEqual(len(cms_seam.cms_calls), 4)
                else:
                    self.assertIsNone(interval)
                    self.assertTrue(any(item.status in FAILING_STATUSES for item in findings), defect)

    def test_native_scratch_removal_requires_original_containment_and_keeps_first_interruption(self):
        from mobile_release import _command_process as command, ios
        from mobile_release.owned_process import ProcessError
        from .test_lifetime_evidence import guard, handler_model

        # These are local filesystem/ledger models, never native finality
        # evidence. No process can start; the fixture owns its outer directory.
        for mode in ("settled-invalid", "unpublished", "observation-error", "interrupted-unpublished"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as root, handler_model(), \
                    patch.object(ios, "_RETAINED_NATIVE_SCRATCH", []) as retained, \
                    patch.object(command.native, "create", side_effect=AssertionError("no native fixture dispatch")):
                owner = guard()
                primary = KeyboardInterrupt("first interruption") if mode.startswith("interrupted") else ValidationError("invalid synthetic IPA")
                expected = KeyboardInterrupt if isinstance(primary, KeyboardInterrupt) else (
                    ValidationError if mode == "settled-invalid" else ProcessError)
                try:
                    with ExitStack() as observation, self.assertRaises(expected) as caught:
                        with ios._native_scratch(prefix="ipa-", directory=Path(root), cancellation=owner) as (scratch, actual):
                            self.assertIs(actual, owner)
                            temporary = retained[-1][0]
                            self.assertFalse(temporary.finalizer.alive)
                            (scratch / "synthetic-input").write_bytes(b"owned fixture")
                            if "unpublished" in mode:
                                engine = command._Outer(owner, False, 30, None, None, suppress_cancel=False)
                                self.assertFalse(engine.ctx.child_acquisition.attempted)
                                self.assertIsNone(engine.slot.read())
                            elif mode == "observation-error":
                                observation.enter_context(patch.object(owner.lifetime_ledger, "verdict",
                                                                       side_effect=RuntimeError("observation failed")))
                            raise primary
                    self.assertEqual(scratch.exists(), mode != "settled-invalid")
                    self.assertEqual(owner.lifetime_ledger.fatal, mode != "settled-invalid")
                    self.assertEqual(bool(retained), mode != "settled-invalid")
                    if mode == "settled-invalid" or isinstance(primary, KeyboardInterrupt):
                        self.assertIs(caught.exception, primary)
                    else:
                        self.assertTrue(caught.exception.fatal)
                    if retained:
                        self.assertFalse(retained[0][0].finalizer.alive)
                        self.assertEqual((scratch / "synthetic-input").read_bytes(), b"owned fixture")
                finally:
                    owner.restore()

    def test_native_scratch_incomplete_acquisition_never_publishes_successful_cleanup(self):
        from mobile_release import ios
        from mobile_release.owned_process import ProcessError
        from .test_lifetime_evidence import guard, handler_model

        acquire = ios.OwnedTemporaryDirectory.acquire
        for mode in ("no-name", "return-lost", "identity-missing"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as root, handler_model(), \
                    patch.object(ios, "_RETAINED_NATIVE_SCRATCH", []) as retained:
                owner = guard()
                primary = KeyboardInterrupt("acquisition return lost") if mode == "return-lost" else OSError("acquisition failed")

                def fail(temporary):
                    self.assertFalse(temporary.finalizer.alive)
                    if mode != "no-name":
                        acquire(temporary)
                        if mode == "identity-missing":
                            temporary.state["identity"] = None
                    raise primary

                try:
                    with patch.object(ios.OwnedTemporaryDirectory, "acquire", new=fail), \
                            self.assertRaises(KeyboardInterrupt if mode == "return-lost" else ProcessError) as caught:
                        with ios._native_scratch(prefix="ipa-", directory=Path(root), cancellation=owner):
                            self.fail("incomplete acquisition was yielded")
                    self.assertTrue(owner.lifetime_ledger.fatal)
                    self.assertEqual(len(retained), 1)
                    temporary, actual, state = retained[0]
                    self.assertIs(actual, owner)
                    self.assertFalse(temporary.finalizer.alive)
                    self.assertTrue(state["attempted"])
                    self.assertFalse(state["acquired"])
                    self.assertEqual(state["removed"], mode != "no-name")
                    if mode == "return-lost":
                        self.assertIs(caught.exception, primary)
                    else:
                        self.assertTrue(caught.exception.fatal)
                    self.assertFalse(list(Path(root).iterdir()))
                finally:
                    owner.restore()

    def test_outer_native_scratch_cannot_remove_retained_inner_namespace(self):
        from mobile_release import ios
        from mobile_release.owned_process import ProcessError
        from .test_lifetime_evidence import guard, handler_model

        cleanup = ios.OwnedTemporaryDirectory.cleanup
        for mode in ("replacement", "missing-root", "remove-failure", "interrupted-replacement"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as root, handler_model(), \
                    patch.object(ios, "_RETAINED_NATIVE_SCRATCH", []) as retained:
                owner, calls = guard(), []
                primary = KeyboardInterrupt("first body interruption")

                def observed(temporary):
                    calls.append(Path(temporary.name))
                    if mode == "remove-failure" and Path(temporary.name) == inner:
                        raise PermissionError("synthetic one-attempt cleanup failure")
                    cleanup(temporary)

                try:
                    with patch.object(ios.OwnedTemporaryDirectory, "cleanup", new=observed), \
                            self.assertRaises(KeyboardInterrupt if mode.startswith("interrupted") else ProcessError) as caught:
                        with ios._native_scratch(prefix="outer-", directory=Path(root), cancellation=owner) as (outer, actual):
                            with ios._native_scratch(prefix="inner-", directory=outer, cancellation=actual) as (inner, same):
                                self.assertIs(same, owner)
                                (inner / "original").write_bytes(b"original fixture")
                                moved = outer / "moved-inner"
                                if mode != "remove-failure":
                                    inner.rename(moved)
                                    if mode != "missing-root":
                                        inner.mkdir(mode=0o700)
                                        (inner / "replacement").write_bytes(b"replacement fixture")
                                if mode.startswith("interrupted"):
                                    raise primary
                    self.assertTrue(outer.is_dir())
                    self.assertEqual(calls, [] if mode == "missing-root" else [inner])
                    self.assertEqual(len(retained), 2)
                    self.assertTrue(all(not item[0].finalizer.alive for item in retained))
                    self.assertTrue(owner.lifetime_ledger.fatal)
                    self.assertTrue(owner.lifetime_ledger.verdict().contained,
                                    "filesystem uncertainty cannot invent a living native consumer")
                    if mode == "remove-failure":
                        self.assertEqual((inner / "original").read_bytes(), b"original fixture")
                    else:
                        self.assertEqual((moved / "original").read_bytes(), b"original fixture")
                        if mode != "missing-root":
                            self.assertEqual((inner / "replacement").read_bytes(), b"replacement fixture")
                    if mode.startswith("interrupted"):
                        self.assertIs(caught.exception, primary)
                    else:
                        self.assertTrue(caught.exception.fatal and caught.exception.contained)
                finally:
                    owner.restore()


    def test_artifact_observation_keeps_actual_signing_dates_and_saved_policy_separate(self) -> None:
        """Real observer/pure policy bodies, inert original native/snapshot ports."""
        from contextlib import nullcontext
        from mobile_release import ios
        from mobile_release.ios_artifacts import _Application, _File

        fixed_now = datetime(2026, 10, 9, tzinfo=timezone.utc)
        certificate = b"actual signer certificate"
        signer = hashlib.sha256(certificate).hexdigest()
        root = Path("/owned-snapshot/Payload/Reader.app")
        fields = {
            "CFBundleIdentifier": ("str", "com.example.reader"),
            "CFBundleShortVersionString": ("str", "1.2.3"),
            "CFBundleVersion": ("str", "42"),
            "CFBundleExecutable": ("str", "Reader"),
        }
        member = _File(1, "1" * 64, b"none")
        macho = types.SimpleNamespace(cpu=16777228, subtype=0)
        application = _Application({}, {"Reader": (macho,)}, (macho,),
            {"Info.plist": ("dict", tuple(sorted(fields.items())))},
            {"Info.plist": member, "Reader": member, "embedded.mobileprovision": member})
        guard, saved = object(), object()
        events = []
        deadline = types.SimpleNamespace(check=lambda: events.append("deadline-check"))
        operation = types.SimpleNamespace(inspection_deadline=deadline,
            inputs=types.SimpleNamespace(config=saved), _ipa_layout=(root, application),
            require=lambda config, cancellation: self.assertEqual((config, cancellation), (saved, guard)),
            inspection_checkpoint=lambda: events.append("post"),
            data_refusal=lambda error: events.append(("known-refusal", type(error))),
            snapshot=types.SimpleNamespace(assert_unchanged=lambda: events.append("snapshot-post")))
        profile = self._profile(certificate)
        expiry = [False]

        def actual_leaf_dates(*args, **kwargs):
            self.assertNotIn("expected_team_id", kwargs)
            self.assertNotIn("expected_fingerprint", kwargs)
            kwargs["_observation"].interval(ios._certificate_validity_bounds,
                ["Jan  1 00:00:00 2020 GMT"],
                ["Jan  1 00:00:00 2021 GMT" if expiry[0] else "Jan  1 00:00:00 2099 GMT"])
            return signer

        with ExitStack() as stack:
            stack.enter_context(patch.object(ios, "_artifact_operation", return_value=operation))
            stack.enter_context(patch.object(ios, "_artifact_tool", side_effect=lambda name, dl: "/owned/" + name))
            stack.enter_context(patch.object(ios, "_utc_now", return_value=fixed_now))
            scratch = stack.enter_context(patch.object(ios, "_native_scratch",
                side_effect=lambda **kwargs: nullcontext((Path("/owned-scratch"), guard))))
            leaf = stack.enter_context(patch.object(ios, "_codesign_fingerprint", side_effect=actual_leaf_dates))
            stack.enter_context(patch.object(ios, "_codesign_team", return_value="ABCDE12345"))
            stack.enter_context(patch.object(ios, "_nested_codesign_identities", return_value=[]))
            profile_read = stack.enter_context(patch.object(ios, "_profile_details", return_value=profile))
            stack.enter_context(patch.object(ios, "_codesign_entitlements", return_value=self._signed_entitlements()))
            result = ios.inspect_artifact_ipa(operation, cancellation=guard)
            self.assertTrue(result.structure_ok)
            self.assertEqual((result.bundle_id, result.version_name, result.version_build),
                             ("com.example.reader", "1.2.3", "42"))
            self.assertEqual((result.signer_sha256, result.team_id), (signer, "ABCDE12345"))
            self.assertEqual((result.signature_ok, result.profile_ok, result.current_validity_ok), (True, True, True))
            self.assertEqual((result.signature_reason, result.profile_reason, result.current_validity_reason),
                             ("none", "none", "none"))
            self.assertIn("snapshot-post", events)
            self.assertIn("deadline-check", events)
            expiry[0] = True
            result = ios.inspect_artifact_ipa(operation, cancellation=guard)
            self.assertEqual((result.signature_ok, result.profile_ok, result.current_validity_ok), (True, True, False))
            self.assertEqual(result.current_validity_reason, "signing-time-invalid")
            expiry[0] = False
            profile["ExpirationDate"] = datetime(2021, 1, 1, tzinfo=timezone.utc)
            result = ios.inspect_artifact_ipa(operation, cancellation=guard)
            self.assertEqual((result.signature_ok, result.profile_ok, result.current_validity_ok), (True, True, False))
            with self.assertRaises(ValidationError):
                ios._profile_validity(profile)  # Ordinary validator never borrows the observation exception.
            profile["ExpirationDate"] = datetime(2099, 1, 1, tzinfo=timezone.utc)
            profile["Entitlements"]["beta-reports-active"] = False
            result = ios.inspect_artifact_ipa(operation, cancellation=guard)
            self.assertTrue(result.signature_ok)
            self.assertFalse(result.profile_ok)
            self.assertEqual(result.profile_reason, "profile-invalid")
            self.assertIsNone(result.current_validity_ok)
            profile["Entitlements"]["beta-reports-active"] = True
            with patch.object(ios, "_artifact_tool", return_value=None):
                before = leaf.call_count, scratch.call_count, profile_read.call_count
                result = ios.inspect_artifact_ipa(operation, cancellation=guard)
                self.assertEqual(before, (leaf.call_count, scratch.call_count, profile_read.call_count))
                self.assertEqual((result.signature_ok, result.profile_ok, result.current_validity_ok), (None, None, None))
                self.assertEqual(result.signature_reason, "tools-unavailable")
            with patch.object(ios, "_artifact_tool", side_effect=lambda name, dl: None if name == "security" else "/owned/" + name):
                result = ios.inspect_artifact_ipa(operation, cancellation=guard)
                self.assertTrue(result.signature_ok)
                self.assertIsNone(result.profile_ok)
                self.assertEqual(result.profile_reason, "tools-unavailable")
            leaf.side_effect = ios._ArtifactIPARejection("signature", "known negative")
            result = ios.inspect_artifact_ipa(operation, cancellation=guard)
            self.assertFalse(result.signature_ok)
            self.assertEqual(result.signature_reason, "signature-invalid")
            self.assertIsNone(result.profile_ok)
            for failure in (ValidationError("provider original failed"),
                            ios.ProcessCleanupError("unconfirmed original cleanup")):
                leaf.side_effect = failure
                with self.assertRaises(type(failure)) as caught:
                    ios.inspect_artifact_ipa(operation, cancellation=guard)
                self.assertIs(caught.exception, failure)
            refusal = ios.ProcessCleanupError("negative cannot settle original")
            leaf.side_effect = ios._ArtifactIPARejection("signature", "known negative")
            with patch.object(operation, "data_refusal", side_effect=refusal):
                with self.assertRaises(ios.ProcessCleanupError) as caught:
                    ios.inspect_artifact_ipa(operation, cancellation=guard)
                self.assertIs(caught.exception, refusal)

    def test_artifact_policy_extractions_and_layout_reuse_preserve_closed_boundaries(self) -> None:
        from mobile_release import ios
        from mobile_release.ios_artifacts import _Application, _File

        profile = self._profile(b"certificate")
        ios._ipa_profile_policy(profile, "com.example.reader", "ABCDE12345")
        with self.assertRaises(ValidationError):
            ios._ipa_profile_policy(profile, "com.different.app", "ABCDE12345")
        with self.assertRaises(ValidationError):
            ios._ipa_profile_policy(profile, "com.example.reader", "ZZZZZ12345")
        self.assertTrue(ios._ipa_signed_entitlements_match(self._signed_entitlements(), "com.example.reader", "ABCDE12345"))
        self.assertFalse(ios._ipa_signed_entitlements_match(self._signed_entitlements(**{"get-task-allow": 0}),
                                                         "com.example.reader", "ABCDE12345"))
        self.assertFalse(ios._ipa_signed_entitlements_match(self._signed_entitlements(), "com.different.app", "ABCDE12345"))
        root = Path("/owned/Payload/Reader.app")
        leaf = _File(8, "1" * 64, b"\xcf\xfa\xed\xfe")
        slices = (types.SimpleNamespace(cpu=16777228, subtype=0), types.SimpleNamespace(cpu=12, subtype=9))
        application = _Application({}, {"Reader": slices}, slices,
            {"Info.plist": ("dict", (("CFBundleExecutable", ("str", "Reader")),))}, {"Reader": leaf})
        operation = types.SimpleNamespace(inspection_deadline=object(), inputs=types.SimpleNamespace(config=object()),
            _ipa_layout=(root, application), require=lambda *args: None,
            inspection_checkpoint=lambda: None, data_refusal=lambda error: None)
        with patch.object(ios, "_artifact_operation", return_value=operation), \
                patch.object(Path, "rglob", side_effect=AssertionError("no second walker")), \
                patch.object(Path, "read_bytes", side_effect=AssertionError("no second plist reader")):
            observed = ios._ArtifactIPASigning(operation, object())
            self.assertEqual(observed.executable(root), root / "Reader")
            self.assertEqual(observed.architectures(root), ("16777228,0", "12,9"))
            with self.assertRaises(ValidationError):
                observed.relative(Path("/foreign/Reader"))
            with patch.object(ios, "_ipa_native_tools", return_value=True), \
                    patch.object(ios, "_run_native", return_value=types.SimpleNamespace(returncode=1)):
                with self.assertRaises(ios._ArtifactIPARejection) as rejected:
                    ios._codesign_fingerprint(root, Path("/scratch"), deadline=operation.inspection_deadline,
                                              _observation=observed)
                self.assertEqual(rejected.exception.kind, "signature")
                with self.assertRaises(ValidationError) as legacy:
                    ios._codesign_fingerprint(root, Path("/scratch"), deadline=operation.inspection_deadline)
                self.assertIs(type(legacy.exception), ValidationError)
            operation._ipa_layout = (root, _Application({}, {}, (), {}, {}))
            with self.assertRaises(ValidationError):
                observed.check()
        for before, after in (([], []), (["bad"], ["bad"]),
                              (["Jan  1 00:00:00 2099 GMT"], ["Jan  1 00:00:00 2020 GMT"])):
            with self.assertRaises(ValidationError):
                ios._certificate_validity_bounds(before, after)
        with self.assertRaises(ValueError):
            ios._ArtifactIPARejection("authority", "not a DATA rejection kind")

if __name__ == "__main__":
    unittest.main()
