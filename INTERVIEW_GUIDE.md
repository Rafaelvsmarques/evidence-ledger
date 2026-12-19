# Guia de entrevista / Interview guide

## Contexto e narrativa verdadeira

“Desenvolvi com assistência de IA um protótipo local para estudar gestão de evidências fictícias, verificação por SHA-256, transações SQLite e auditoria encadeada. Reproduzi (após executar pessoalmente) os testes e consigo explicar a arquitetura e suas limitações.” Use a última afirmação **somente depois** de executar e compreender os testes.

**Related roles:** IT support/troubleshooting, junior backend, information security, digital forensics, governance, automation, QA. This demo practices Python, SQL, hashing, transaction integrity, CLI automation and authorization. It does not establish production security engineering or forensic certification.

## Questões e respostas para estudar

1. **Por que SHA-256 não é criptografia?** É uma função de resumo determinística; não há chave de decriptação e não protege confidencialidade.
2. **Como o hash de cada evento é produzido?** JSON canônico com sequência, timestamp, ator, ação, UUID, payload e hash anterior; serializado UTF-8 e resumido por SHA-256.
3. **Por que registrar e auditar na mesma transação?** Evita uma evidência inserida sem evento correspondente se surgir erro entre operações.
4. **Qual o papel do controle de acesso?** A CLI autentica uma conta e o serviço valida tokens em memória; viewer só consulta, analyst registra/transfere, admin também cria usuários. Permissões do sistema operacional continuam indispensáveis.
5. **O que acontece se uma pessoa modificar o banco diretamente?** Verificação pode detectar alterações simples; uma pessoa que consiga reescrever todos os dados e hashes pode produzir um histórico internamente consistente. Falta uma âncora externa.
6. **Qual a diferença entre verificar o arquivo e a cadeia?** `verify-file` compara bytes candidatos com digest registrado; `verify` valida as cópias armazenadas e sua coerência com os eventos.
7. **Por que PBKDF2 e salt?** O salt aleatório dificulta tabelas pré-computadas e reutilização de hashes entre contas; o trabalho repetido torna tentativas de adivinhação mais custosas. Não substitui MFA e throttling.
8. **Por que usar SQLite e não PostgreSQL?** Uma aplicação local e pequena não exige servidor extra. Para concorrência distribuída, volumes grandes e políticas operacionais, a decisão deve ser revista.

## Practical exercises

1. Reproduce registration, transfer and report with the sample file; explain the event envelope.
2. Run the test suite. Trace `test_content_tampering` and `test_payload_tampering_detected_and_writes_blocked` yourself.
3. Add a unit test for malformed metadata and explain why the operation must not create an audit event.
4. Design a digitally signed, independently stored audit root. Explain how rollback and wholesale rewrite would still be handled.
5. Measure verification with several synthetic files (record hardware, sizes, Python version and wall time; avoid real files). Explain O(total bytes + events).
6. Propose a migration to content-addressed storage for large files without weakening atomicity.

Reasons for possible rejection: no external anchoring or production deployment; all roles are local; demo scale is bounded; AI-generated work must be explained and validated by the candidate. Do not claim these limitations are solved.
