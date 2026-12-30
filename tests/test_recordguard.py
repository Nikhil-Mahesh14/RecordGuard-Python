import tempfile
import unittest
from pathlib import Path

from recordguard import RecordGuard


class RecordGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.data_dir = self.root / "data"
        self.document = self.root / "sample.txt"
        self.document.write_text("Original public record", encoding="utf-8")
        self.app = RecordGuard(self.data_dir)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_register_and_verify_original_document(self):
        record_id = self.app.register_document(self.document, "Test Owner")
        result = self.app.verify_document(record_id, self.document)
        self.assertEqual(result["status"], "VERIFIED")

    def test_modified_document_is_detected(self):
        record_id = self.app.register_document(self.document, "Test Owner")
        changed = self.root / "changed.txt"
        changed.write_text("Modified public record", encoding="utf-8")
        result = self.app.verify_document(record_id, changed)
        self.assertEqual(result["status"], "TAMPERED")

    def test_duplicate_active_document_is_rejected(self):
        self.app.register_document(self.document, "Test Owner")
        with self.assertRaises(ValueError):
            self.app.register_document(self.document, "Another Owner")

    def test_revoked_record_cannot_be_verified(self):
        record_id = self.app.register_document(self.document, "Test Owner")
        self.app.revoke_record(record_id, "Record superseded")
        result = self.app.verify_document(record_id, self.document)
        self.assertEqual(result["status"], "REVOKED")

    def test_records_persist_after_reopening(self):
        record_id = self.app.register_document(self.document, "Test Owner")
        reopened = RecordGuard(self.data_dir)
        self.assertIn(record_id, reopened.records)


if __name__ == "__main__":
    unittest.main()
