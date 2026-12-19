# Roadmap and backlog

The first release is a working local MVP, not a production release.

- [x] Integrity checks, custody registration/transfer and metadata reports.
- [x] Local roles and synthetic demonstration file.
- [x] Unit/integration tests for common tampering and role denial.
- [ ] Owner-led reproduction on Windows; technical walkthrough and independent code review.
- [ ] CI execution and Docker smoke test.
- [ ] Improve malformed DB failure reporting, authentication rate limiting and read/failed-login audit.
- [ ] Define an independent signed/anchored audit-head scheme and a secure restoration protocol.
- [ ] File streaming/chunking, encrypted storage and larger synthetic datasets.
- [ ] Reproducible benchmark, retention controls, validated backup and recovery.
- [ ] Assess remote identity and least privilege before any authenticated web interface.
- [ ] Independent forensic/security validation and regulatory review before any real evidence use.

Next 7 days: reproduce CLI/test workflow on Windows and explain SHA-256 vs digital signature.
Next 30 days: review auth, add security tests, benchmark synthetic evidence sets.
Next 90 days: investigate external anchoring and storage migration; document decisions.
