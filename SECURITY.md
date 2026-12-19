# Segurança / Security

## Escopo

Protótipo educacional local, exclusivamente com arquivos fictícios. Não é uma ferramenta certificada nem garante validade jurídica. O software não oferece criptografia em repouso e o SHA-256 não comprova a origem ou a autenticidade da evidência.

## Controles implementados

- Prepared/parameterized SQLite queries, bounded file input and metadata validation.
- OS-exclusive database creation, refusing overwrite; initial POSIX mode 0600 (Windows ACLs must be managed separately).
- PBKDF2-HMAC-SHA256 with 600,000 rounds and per-user random salts; constant-time digest comparison, in-process random session tokens; role checks.
- Atomic registration and custody writes with hash-linked audit events.
- Verification recomputes SHA-256 over stored bytes and audit events, compares reconstructed state and role roster, and blocks mutations after detectable corruption.
- Exports exclude raw evidence bytes and credential hashes. Metadata can still contain sensitive data. Never publish local reports or database files.

## Threat model and residual risks

| Risk | Residual limitation |
|---|---|
| Direct SQLite access | Local OS privileges bypass application authentication and role checks. Restrict directory/file permissions and avoid shared disks. |
| Complete rewrite | A privileged attacker can rewrite SQLite and recompute every digest, or restore an earlier consistent snapshot. No independent trust anchor. |
| Physical access | No at-rest encryption; file contents and metadata are readable to authorized OS processes. |
| Password guessing / replacement | No lockout, MFA, recovery, secure remote authentication, or verification of password-hash changes. |
| Malicious files | Files are stored as inert bytes, never executed; no antivirus or file format inspection. |
| Timestamps | Local UTC clock is not independently validated or certified. |
| Custody | Custodian labels are entered by operators, not personal identity proofs. Read/auth failure audit is not implemented. |
| Integrity and availability | Chain verification is O(total bytes + all events), unsuitable for high-volume acquisition. No automatic backup or disaster recovery. |
| Privacy | Metadata and reports may reveal sensitive information. Do not use real personal data. No retention/redaction engine. |

Never submit a real evidence file, credentials, database or sensitive report in a public issue. For a vulnerability, privately contact the repository owner using an agreed channel, and provide a minimal synthetic reproduction. No dedicated security contact or production support guarantee is offered.

## Before production

Independent security and forensic review, OS/identity integration, key management, signed and externally anchored chain state, encrypted storage, trusted timestamps, backups with restoration drills, role/permission governance, bounded resources and legal/regulatory assessment are required. Do not interpret the current demo as compliance with LGPD, a forensic standard or evidentiary rules.
