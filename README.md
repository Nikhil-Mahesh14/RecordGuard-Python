# RecordGuard — Python Document Integrity Toolkit

RecordGuard is a small command-line application that registers documents by
calculating their SHA-256 hashes and later checks whether a submitted file
matches the registered content.

It is an educational Python project demonstrating practical programming
concepts through a cybersecurity-flavoured use case.

## Features

- Register a document with an owner name.
- Calculate SHA-256 using chunked file reading.
- Detect duplicate active documents.
- Verify a document against its registered hash.
- Report `VERIFIED`, `TAMPERED`, or `REVOKED`.
- Revoke a record with a reason.
- View an audit history of operations.
- Persist records locally using JSON.
- Run automated tests using Python's built-in `unittest`.

## Requirements

- Python 3.8+
- No third-party dependencies

## Run

```bash
python recordguard.py
```

Choose option 1 to register a document. Note the record ID, then choose option
2 to verify the same document. To demonstrate tamper detection, make a copy
of the file, change its contents, and verify the changed copy using the
original record ID.

## Run tests

From the project root:

```bash
python -m unittest discover -s tests -v
```

## Project structure

```text
RecordGuard-Python/
├── recordguard.py
├── tests/
│   └── test_recordguard.py
├── README.md
├── INTERVIEW_GUIDE.md
└── .gitignore
```

## How it works

1. Registration reads a file in binary mode and calculates its SHA-256 digest.
2. The record ID, owner, filename, digest, timestamp, and status are stored in
   `data/registry.json`.
3. Verification calculates the submitted file's digest again.
4. The new digest is compared with the stored digest.
5. Matching content is reported as `VERIFIED`; a different digest is reported
   as `TAMPERED`.

## Limitations and honest scope

This is a local prototype, not a production public-record platform.
The JSON registry and audit history can be edited by someone with filesystem
access. The audit log is useful for demonstration but is not immutable.
There is no blockchain consensus, digital signature, authentication, encryption,
or zero-knowledge proof in this project. SHA-256 provides a content-integrity
fingerprint; it does not by itself prove who created a document or whether
the document is authentic.

## Possible future improvements

- Search records by owner or filename.
- Export audit events to CSV.
- Add a SQLite database.
- Add digital signatures and role-based access.
- Anchor record hashes to a blockchain for independently verifiable history.
- Add a proper test suite for error cases and edge conditions.
