"""
RecordGuard: a small document-integrity verification toolkit.

This is an educational local prototype. JSON files are not an immutable
blockchain and the audit log is not protected against a privileged editor.
"""

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path


class RecordGuard:
    """Register, verify, list, and revoke document records."""

    def __init__(self, data_dir="data"):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.registry_path = self.data_dir / "registry.json"
        self.audit_path = self.data_dir / "audit_log.json"
        self.records = self._load_json(self.registry_path, {})
        self.audit_events = self._load_json(self.audit_path, [])

    @staticmethod
    def _load_json(path, default):
        if not path.exists():
            return default
        try:
            with path.open("r", encoding="utf-8") as file:
                return json.load(file)
        except (json.JSONDecodeError, OSError):
            raise ValueError(f"Could not read valid JSON data from {path}")

    @staticmethod
    def calculate_hash(file_path):
        """Return the SHA-256 digest of a file, reading it in chunks."""
        digest = hashlib.sha256()
        with Path(file_path).open("rb") as file:
            for chunk in iter(lambda: file.read(4096), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _timestamp():
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def _save(self):
        with self.registry_path.open("w", encoding="utf-8") as file:
            json.dump(self.records, file, indent=4)
        with self.audit_path.open("w", encoding="utf-8") as file:
            json.dump(self.audit_events, file, indent=4)

    def _log(self, action, record_id, details):
        self.audit_events.append({
            "timestamp": self._timestamp(),
            "action": action,
            "record_id": record_id,
            "details": details,
        })

    def register_document(self, file_path, owner):
        """Register a file and return its new record ID."""
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Document not found: {path}")
        if not owner.strip():
            raise ValueError("Owner name cannot be empty.")

        file_hash = self.calculate_hash(path)

        for record_id, record in self.records.items():
            if record["sha256"] == file_hash and record["status"] == "active":
                raise ValueError(
                    f"This document is already registered as record {record_id}."
                )

        record_id = uuid.uuid4().hex[:8].upper()
        self.records[record_id] = {
            "file_name": path.name,
            "owner": owner.strip(),
            "sha256": file_hash,
            "registered_at": self._timestamp(),
            "status": "active",
        }
        self._log("REGISTER", record_id, f"Registered {path.name}")
        self._save()
        return record_id

    def verify_document(self, record_id, file_path):
        """Compare a supplied file with the hash stored for a record."""
        if record_id not in self.records:
            raise KeyError(f"Unknown record ID: {record_id}")

        record = self.records[record_id]
        if record["status"] != "active":
            return {"status": "REVOKED", "match": False}

        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Document not found: {path}")

        submitted_hash = self.calculate_hash(path)
        matches = submitted_hash == record["sha256"]
        result = "VERIFIED" if matches else "TAMPERED"
        self._log("VERIFY", record_id, result)
        self._save()
        return {
            "status": result,
            "match": matches,
            "stored_hash": record["sha256"],
            "submitted_hash": submitted_hash,
        }

    def list_records(self):
        """Return records in a stable, readable order."""
        return [
            {"record_id": record_id, **record}
            for record_id, record in sorted(self.records.items())
        ]

    def revoke_record(self, record_id, reason):
        if record_id not in self.records:
            raise KeyError(f"Unknown record ID: {record_id}")
        if self.records[record_id]["status"] == "revoked":
            raise ValueError("This record is already revoked.")
        if not reason.strip():
            raise ValueError("Please provide a revocation reason.")

        self.records[record_id]["status"] = "revoked"
        self.records[record_id]["revocation_reason"] = reason.strip()
        self.records[record_id]["revoked_at"] = self._timestamp()
        self._log("REVOKE", record_id, reason.strip())
        self._save()

    def get_audit_events(self):
        return list(self.audit_events)


def print_menu():
    print("\n========== RECORDGUARD ==========")
    print("1. Register document")
    print("2. Verify document")
    print("3. List registered records")
    print("4. Revoke record")
    print("5. View audit history")
    print("0. Exit")


def main():
    app = RecordGuard()

    while True:
        print_menu()
        choice = input("Choose an option: ").strip()

        try:
            if choice == "1":
                path = input("Document path: ").strip().strip('"')
                owner = input("Owner name: ")
                record_id = app.register_document(path, owner)
                print(f"Registered successfully. Record ID: {record_id}")

            elif choice == "2":
                record_id = input("Record ID: ").strip().upper()
                path = input("Document path to verify: ").strip().strip('"')
                result = app.verify_document(record_id, path)
                print(f"Verification result: {result['status']}")
                if "stored_hash" in result:
                    print(f"Stored SHA-256:    {result['stored_hash']}")
                    print(f"Submitted SHA-256: {result['submitted_hash']}")

            elif choice == "3":
                records = app.list_records()
                if not records:
                    print("No records registered yet.")
                for record in records:
                    print(
                        f"{record['record_id']} | {record['file_name']} | "
                        f"{record['owner']} | {record['status']}"
                    )

            elif choice == "4":
                record_id = input("Record ID to revoke: ").strip().upper()
                reason = input("Reason: ")
                app.revoke_record(record_id, reason)
                print("Record revoked.")

            elif choice == "5":
                for event in app.get_audit_events():
                    print(
                        f"{event['timestamp']} | {event['action']} | "
                        f"{event['record_id']} | {event['details']}"
                    )

            elif choice == "0":
                print("Thank you for using RecordGuard.")
                break

            else:
                print("Invalid choice. Enter a number from 0 to 5.")

        except (ValueError, KeyError, FileNotFoundError, OSError) as error:
            print(f"Error: {error}")


if __name__ == "__main__":
    main()
