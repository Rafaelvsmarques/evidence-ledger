# Arquitetura / Architecture decisions

## Cenário empresarial hipotético

Um laboratório interno recebe arquivos de teste para investigar incidentes de TI. Precisa identificar cada cópia, conferir sua integridade ao longo do trabalho e documentar transferências. Neste MVP, o operador registra um arquivo fictício, informa custodiante e metadados e entrega a outro custodiante. Um observador pode conferir o relatório sem editar registros. O cenário é uma hipótese de produto, não experiência com cliente ou caso real.

**Critérios de aceitação:** hash reproduzível sobre os bytes efetivamente armazenados; alteração de BLOB, metadados ou vínculo de evento torna a verificação inválida; transferência registra origem/destino; perfil viewer não altera; relatório JSON não contém bytes ou credenciais; nenhum serviço externo necessário.

## Design e decisões (ADRs)

| Decision | Rationale | Trade-off |
|---|---|---|
| ADR-01 Python stdlib CLI | Lightweight and runs offline on modest Windows/Linux computers | No web dashboard or remote multiuser access |
| ADR-02 SQLite local database with BLOBs | Registration and audit event are committed atomically; simple backup of closed DB | 10 MiB per file cap; application scans all bytes during integrity checks; no special encrypted storage |
| ADR-03 Canonical JSON hash chain | Easy to reproduce and explain using deterministic key sorting and UTF-8 | Not a signature or independent proof; wholesale chain rewrite remains possible |
| ADR-04 PBKDF2 with random salt | Avoid plaintext passwords and network identity dependencies | No account recovery, MFA, throttling or identity-provider integration |
| ADR-05 Roles and parameterized SQL | Demonstrate least privilege within application boundary | Direct database access bypasses all roles |
| ADR-06 JSON reports on stdout | Automation and machine-readable exports without a paid service | No PDF signing, report redaction or evidence extraction |

## Data schema

- `users(username, role, salt, password_hash)`
- `evidence(id, name, sha256, size, content, metadata, custodian, created_at, created_by)`
- `audit(seq, event_time, actor, action, evidence_id, payload, previous_hash, event_hash)`

The first event references 64 ASCII zeroes. Each event digest is SHA-256 over canonical UTF-8 JSON containing sequence, event UTC time, actor, action, evidence UUID (or null), payload object and previous hash. The registration payload snapshots public metadata and digest. Transfer events carry `from`, `to` and `reason`; verification reconstructs the expected current custodian. User-creation events track usernames/roles, not credential hashes. All mutations execute as a single SQLite transaction using `BEGIN IMMEDIATE`.

## Observable behavior

`verify` returns validity, number of evidence records and events, chain head SHA-256, UTC verification time and inconsistency messages. These counts are reproducible locally (not a throughput benchmark). The report includes that verification result. A separately protected copy of the chain head can help detect further alterations but is not implemented by this MVP.

## Commercial potential / potencial comercial

Hypothesis: internal digital investigations, incident response teams and QA labs may benefit from a simple inventory of test evidence and custody. A future service could provide encrypted storage, identity integration, retention controls, externally anchored integrity proofs, signed reports and controlled exports. Before considering monetization, interview potential users about workflows and constraints, develop a threat model, evaluate open-source alternatives and measure storage, support and compliance costs. No client interviews, cost forecasts, market validation or revenue claims have been made.

## Sources for further learning

- Python documentation: https://docs.python.org/3/library/hashlib.html
- Python SQLite interface: https://docs.python.org/3/library/sqlite3.html
- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

References are further reading, not a statement of legal or regulatory compliance.
