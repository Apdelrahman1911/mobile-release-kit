from io import BytesIO
import unittest
import zipfile

from mobile_release.android_zip import require_aab_content
from mobile_release.android_zip_integrity import AndroidZipIntegrityError, inspect_zip_integrity


class GradleBundleIntegrityTests(unittest.TestCase):
    def test_zero_version_bundle_rejects_matching_headers_with_incorrect_payload_crc(self):
        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(method=method):
                stream = BytesIO()
                with zipfile.ZipFile(stream, "w") as bundle:
                    for name in ("BundleConfig.pb", "base/manifest/AndroidManifest.xml", "base/dex/classes.dex"):
                        info = zipfile.ZipInfo(name)
                        info.create_system = 3
                        info.create_version = info.extract_version = 0
                        bundle.writestr(info, b"fixture", compress_type=method)

                size = len(stream.getvalue())
                result = inspect_zip_integrity(stream, archive_bytes=size, checkpoint=lambda: None)
                require_aab_content(result.metadata)
                first = result.metadata.entries[0]
                self.assertEqual(first.extract_version, 0)

                # Both headers declare the same incorrect CRC. The member still
                # decodes to its declared size, so only the payload check catches it.
                damaged = bytearray(stream.getvalue())
                damaged[first.local_header_offset + 14] ^= 1
                damaged[result.metadata.plan.central_directory.offset + 16] ^= 1
                with self.assertRaises(AndroidZipIntegrityError) as caught:
                    inspect_zip_integrity(BytesIO(damaged), archive_bytes=size, checkpoint=lambda: None)
                self.assertEqual(caught.exception.reason, "crc")
