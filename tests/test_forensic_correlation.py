import unittest

from forensic_correlation.normalization import (
    normalize_text,
    normalize_pid,
    normalize_record_id,
    normalize_image,
    normalize_path,
    normalize_guid,
    normalize_sha256,
    normalize_timestamp,
    timestamp_difference,
    normalize_mapping_category
)


class TestEvidenceNormalization(unittest.TestCase):

    def test_missing_values(self):
        for value in [None, "", "-", "NaN", "N/A"]:
            self.assertIsNone(normalize_text(value))

    def test_integer_pid(self):
        self.assertEqual(normalize_pid("3508"), 3508)

    def test_decimal_pid(self):
        self.assertEqual(normalize_pid("3508.0"), 3508)

    def test_invalid_pid(self):
        for value in ["3508.5", "-1", "abc"]:
            self.assertIsNone(normalize_pid(value))

    def test_record_id_normalization(self):
        self.assertEqual(
            normalize_record_id("5000283.0"),
            normalize_record_id("5000283")
        )

    def test_invalid_record_id(self):
        self.assertIsNone(
            normalize_record_id("5000283.5")
        )

    def test_large_record_id(self):
        self.assertEqual(
            normalize_record_id("9007199254740993"),
            "9007199254740993"
        )

    def test_image_normalization(self):
        self.assertEqual(
            normalize_image(
                r"C:\Windows\System32\PowerShell.EXE"
            ),
            "powershell.exe"
        )

    def test_path_normalization(self):
        self.assertEqual(
            normalize_path(
                r"C:\Windows\System32\SMSS.EXE"
            ),
            normalize_path(
                r"c:\windows\system32\smss.exe"
            )
        )

    def test_truncated_name_not_automatically_matched(self):
        self.assertNotEqual(
            normalize_image("launcher-x64.e"),
            normalize_image("launcher-x64.exe")
        )

    def test_guid_normalization(self):
        self.assertEqual(
            normalize_guid(
                "986F052C-B8CA-67AF-0300-000000005900"
            ),
            "{986f052c-b8ca-67af-0300-000000005900}"
        )

    def test_invalid_guid(self):
        self.assertIsNone(normalize_guid("invalid"))

    def test_zero_guid(self):
        self.assertIsNone(
            normalize_guid(
                "{00000000-0000-0000-0000-000000000000}"
            )
        )

    def test_sha256_normalization(self):
        self.assertEqual(
            normalize_sha256("A" * 64),
            "a" * 64
        )

    def test_invalid_sha256(self):
        self.assertIsNone(normalize_sha256("abc"))

    def test_timestamp_normalization(self):
        value = normalize_timestamp(
            "2025-02-14 21:54:45.000000 UTC"
        )

        self.assertIsNotNone(value)
        self.assertEqual(str(value.tzinfo), "UTC")

    def test_invalid_timestamp(self):
        self.assertIsNone(
            normalize_timestamp("invalid")
        )

    def test_timestamp_difference(self):
        self.assertAlmostEqual(
            timestamp_difference(
                "2025-02-14T21:43:47Z",
                "2025-02-14T21:43:47.549Z"
            ),
            0.549
        )

    def test_missing_timestamp_difference(self):
        self.assertIsNone(
            timestamp_difference(None, None)
        )

    def test_category_harmonization(self):
        self.assertEqual(
            normalize_mapping_category(
                "executable_image_candidate"
            ),
            "executable_candidate"
        )

    def test_unknown_category(self):
        self.assertIsNone(
            normalize_mapping_category("unknown")
        )


if __name__ == "__main__":
    unittest.main()
