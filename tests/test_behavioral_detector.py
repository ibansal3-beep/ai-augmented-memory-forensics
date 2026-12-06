import unittest
from forensic_logs.behavioral_detector import detect


def make_report(image, command="", parent=None, event_id="1"):
    return {
        "processes": [{
            "process_guid": "TEST-GUID",
            "process_id": "100",
            "image": image,
            "parent_image": parent,
            "command_line": command,
            "source_sha256": "synthetic-test-source",
            "events": [{
                "event_id": event_id,
                "record_index": 1,
                "event_record_id": "1",
                "timestamp": "2025-01-01T00:00:00Z",
                "event_data": []
            }]
        }]
    }


class TestBehavioralDetector(unittest.TestCase):

    def rules(self, report):
        return {
            f["rule_id"]
            for f in detect(report)["findings"]
        }

    def test_r5_log_clearing(self):
        report = make_report(
            "wevtutil.exe", "wevtutil.exe cl Application"
        )
        self.assertIn("R5", self.rules(report))

    def test_r5_normal_command(self):
        report = make_report(
            "wevtutil.exe", "wevtutil.exe el"
        )
        self.assertNotIn("R5", self.rules(report))

    def test_r6_office_interpreter(self):
        report = make_report(
            "powershell.exe", parent="WINWORD.EXE"
        )
        self.assertIn("R6", self.rules(report))

    def test_r6_normal_child(self):
        report = make_report(
            "notepad.exe", parent="WINWORD.EXE"
        )
        self.assertNotIn("R6", self.rules(report))

    def test_r7_encoded_command(self):
        report = make_report(
            "powershell.exe",
            "powershell.exe -enc TESTDATA"
        )
        self.assertIn("R7", self.rules(report))

    def test_r7_normal_command(self):
        report = make_report(
            "powershell.exe", "powershell.exe Get-Date"
        )
        self.assertNotIn("R7", self.rules(report))

    def test_r8_temp_execution(self):
        report = make_report(
            r"C:\Windows\Temp\sample.exe"
        )
        self.assertIn("R8", self.rules(report))

    def test_r8_normal_path(self):
        report = make_report(
            r"C:\Windows\System32\notepad.exe"
        )
        self.assertNotIn("R8", self.rules(report))

    def test_r9_remote_thread(self):
        report = make_report(
            "sample.exe", event_id="8"
        )
        self.assertIn("R9", self.rules(report))

    def test_r10_process_tampering(self):
        report = make_report(
            "sample.exe", event_id="25"
        )
        self.assertIn("R10", self.rules(report))

    def test_malware_not_automatically_confirmed(self):
        report = make_report(
            "wevtutil.exe", "wevtutil.exe cl Security"
        )

        finding = detect(report)["findings"][0]

        self.assertFalse(finding["malware_confirmed"])
        self.assertEqual(
            finding["verification_status"],
            "requires_review"
        )


if __name__ == "__main__":
    unittest.main()
