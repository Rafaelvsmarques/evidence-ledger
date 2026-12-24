# Evidence Ledger

[Arquivo de exemplo](examples/fictional-evidence.txt) · [Demonstração](#instalação-e-demonstração) · [Testes](#testes) · [English](#english)

### Quem recebeu o arquivo e o que mudou desde a coleta?

Registre o arquivo fictício, transfira a custódia para o laboratório e consulte o histórico. Depois, verifique o arquivo original. A sequência separa duas perguntas importantes na perícia digital — por onde o arquivo passou e se o conteúdo continua íntegro.

Protótipo local de gestão e verificação de evidências **fictícias** criado para demonstrar integridade de arquivos, rastreabilidade, cadeia de custódia e controle de acesso. Não é uma solução pericial homologada e não substitui procedimentos, ferramentas ou validação jurídica.

## O que funciona

- Cadastro de uma cópia binária (até 10 MiB) com identificador UUID, tamanho, SHA-256, usuário, custodiante, data UTC e metadados estruturados.
- Transferência de custódia com registro de custodiante anterior, novo custodiante e justificativa.
- Trilha de auditoria encadeada por SHA-256 sobre eventos JSON canônicos.
- Contas locais de administrador, analista e observador; autenticação com PBKDF2-HMAC-SHA256, sal individual e comparação de tempo constante.
- Verificação de arquivos armazenados, sequência da auditoria, metadados, custódia e papéis; comparação de um arquivo candidato ao hash registrado.
- Relatório JSON sem bytes da evidência nem hash de senha, pronto para inspeção; nenhum serviço de rede necessário.
- Rejeição de novas alterações quando a integridade do registro apresenta inconsistências detectáveis.

### Fluxo de trabalho / Workflow

```mermaid
flowchart LR
  A[Arquivo fictício] --> B[Registro e SHA-256]
  B --> C[Custódia e transferências]
  C --> D[Auditoria encadeada]
  D --> E[Verificação de integridade]
  E --> F[Relatório JSON]
```

## Instalação e demonstração

Requisitos: Python 3.10 ou superior. Não há dependências Python externas. Execute os comandos na raiz do projeto. No Windows, substitua `python` por `py`, se necessário.

**Atenção:** use exclusivamente o arquivo sintético em `examples` ou seus próprios dados fictícios. A senha é solicitada interativamente; escolha uma senha de demonstração com pelo menos 12 caracteres. O programa não aceita senha na linha de comando.

```sh
python -m evidence_ledger --db demo.db init --admin admin
python -m evidence_ledger --db demo.db --user admin register examples/fictional-evidence.txt --custodian "Recepcao"
python -m evidence_ledger --db demo.db --user admin list
```

Copie o UUID mostrado no cadastro para substituir `EVIDENCE_ID`:

```sh
python -m evidence_ledger --db demo.db --user admin transfer EVIDENCE_ID --to "Laboratorio" --reason "Analise de demonstracao"
python -m evidence_ledger --db demo.db --user admin history --evidence-id EVIDENCE_ID
python -m evidence_ledger --db demo.db --user admin verify-file EVIDENCE_ID examples/fictional-evidence.txt
python -m evidence_ledger --db demo.db --user admin verify
python -m evidence_ledger --db demo.db --user admin report > report.json
python -m evidence_ledger --db demo.db --user admin add-user observador --role viewer
```

Comandos retornam JSON; código de saída `0` indica sucesso, `1` erro operacional ou autorização negada e `2` uma divergência de integridade em `verify`, `verify-file` ou `report`. No `verify-file`, use um arquivo local regular (não um dispositivo ou pipe). O resultado compara o candidato com o digest registrado; execute também `verify`.

Para adicionar metadados, use `--metadata` com objeto JSON de strings, sem chaves duplicadas (opcional; veja `register --help`). Em automação local, o CI pode fornecer as variáveis `EVIDENCE_LEDGER_PASSWORD` e `EVIDENCE_LEDGER_NEW_PASSWORD` (sem colocá-las em arquivos versionados).

| Papel | Consultar/relatar/verificar | Registrar/transferir | Criar contas |
|---|---|---|---|
| admin | sim | sim | sim |
| analyst | sim | sim | não |
| viewer | sim | não | não |

## Testes

```sh
python -m unittest discover -s tests -v
```

Foram executados 15 testes com Python 3.12.16 neste ambiente: 15 passaram. Inclui um teste ponta a ponta com subprocessos reais da CLI. O workflow CI foi incluído para Linux e Windows, mas não foi executado no GitHub neste ambiente. Nenhum teste de intrusão, validação jurídica, benchmark de grande escala ou teste de Docker foi realizado.

## Arquitetura, segurança e evolução

```mermaid
flowchart LR
  CLI[CLI local] --> AUTH[Autenticação e papéis]
  AUTH --> S[Serviço de evidências]
  S --> DB[(SQLite: usuários, evidências e auditoria)]
  S --> R[Relatórios JSON e verificação]
```

Veja [arquitetura e estudo de caso](docs/ARCHITECTURE.md), [segurança e riscos](SECURITY.md), [roadmap](ROADMAP.md), [guia de entrevista](INTERVIEW_GUIDE.md) e [uso de IA](AI_USAGE.md). O banco SQLite e relatórios locais **não devem ser publicados**, mesmo contendo dados de demonstração. O protótipo não oferece armazenamento criptografado, imutabilidade externa, autenticação remota, auditoria de leituras, assinaturas digitais ou garantia de admissibilidade.

### Docker (opcional; não validado neste ambiente)

```sh
docker compose build
docker compose run --rm ledger init --admin admin
docker compose run --rm ledger --user admin register /examples/fictional-evidence.txt --custodian "Recepcao"
docker compose run --rm ledger --user admin verify
```

O Compose usa volume local; não solicita hospedagem nem serviços pagos.

---

## English

Evidence Ledger is a local **fictional evidence** management and integrity-verification prototype. It demonstrates file hashing, custody records, access control, and hash-linked audit events. It is not a certified forensic tool, a legal opinion, or proof of admissibility.

### Features

- Store a bounded local binary copy (10 MiB maximum), UUID, SHA-256, size, UTC timestamp, custodian, creator, and structured metadata.
- Record custody transitions, including previous and new custodian and a reason.
- Verify the stored bytes against the recorded hash, recompute the canonical JSON event chain and reconstruct metadata/custody state.
- Create local administrator, analyst, and read-only viewer accounts. Passwords are salted and hashed with PBKDF2-HMAC-SHA256.
- Compare a candidate file to a recorded digest and export a JSON metadata/audit report without raw evidence bytes or credential hashes.
- Reject writes if detectable inconsistencies are present; no paid service or network dependency.

### Quick start

Python 3.10+ is sufficient. From the repo root, use the supplied **synthetic-only** sample:

```sh
python -m evidence_ledger --db demo.db init --admin admin
python -m evidence_ledger --db demo.db --user admin register examples/fictional-evidence.txt --custodian "Intake"
python -m evidence_ledger --db demo.db --user admin list
python -m evidence_ledger --db demo.db --user admin verify
python -m evidence_ledger --db demo.db --user admin report > report.json
python -m unittest discover -s tests -v
```

You will be prompted for a password (at least 12 characters). Use `--help` for other commands, including `transfer`, `verify-file`, `history` and `add-user`. For custody operations, supply the recorded evidence UUID. Commands produce JSON; exit status 0 means success, 1 means input/authentication/operation error, and 2 means a verification mismatch. Use regular local files for `verify-file` and unique string keys for `register --metadata`. The role matrix above applies equally.

All 15 local tests passed on Python 3.12.16, including a real CLI integration test. GitHub CI and Docker configuration are included but were not executed remotely or built in the development environment. No production security assessment has been performed.

The database is not encrypted. Anyone with write access to the SQLite file could rewrite all records and recompute the chain. Keep data on a restricted local filesystem, never commit it, and consider independent signed/timestamped anchors in a later design. Read operations are not audited. The current UTC timestamp comes from the host clock, not a trusted timestamp authority.

See [architecture and business use case](docs/ARCHITECTURE.md), [security policy](SECURITY.md), [roadmap](ROADMAP.md), [interview guide](INTERVIEW_GUIDE.md), and [AI-assisted development disclosure](AI_USAGE.md).


## Evolução técnica — 19/12/2026

Corrigido o encerramento da CLI quando a senha não é fornecida em ambiente automatizado. O comando informa como usar o terminal ou a variável de ambiente sem expor uma senha nem criar o banco. Regressão incluída: 16 testes locais aprovados. A revisão é técnica e parcial; não representa certificação, auditoria de segurança integral ou autoria exclusivamente humana.


Na validação Windows, a primeira revisão apresentou cancelamento quando NUL foi interpretado como dispositivo de console. O tratamento exige também stderr interativo, e o novo teste de regressão usa timeout. 17 testes passaram localmente no Linux; o resultado Windows depende do workflow deste novo commit.

Consulte o histórico de [GitHub Actions](https://github.com/Rafaelvsmarques/evidence-ledger/actions) para verificar resultados por versão. As evidências locais acima são registros datados; a proteção por âncoras externas e a criptografia permanecem itens de evolução ([issue #1](https://github.com/Rafaelvsmarques/evidence-ledger/issues/1)).

### Experimento de cópia criptografada

[sealed_snapshot.py](evidence_ledger/sealed_snapshot.py) usa AES-GCM e HMAC-SHA256 com chaves independentes, nonce aleatório e escrita exclusiva. Instale `cryptography` no ambiente virtual local; `python -m evidence_ledger.sealed_snapshot self-test` — 2 testes locais aprovados (restauração, adulteração, chave incorreta e não sobrescrita). Com `--help`, veja `init-keys`, `seal` e `restore`. Guarde a chave e a âncora fora do armazenamento da cópia. Limite de 10 MiB; uso apenas sintético. Não protege o banco SQLite ativo, não é trilha externa imutável e não completa o ciclo de chaves. A issue #1 permanece aberta até validação do desenho e integração.
