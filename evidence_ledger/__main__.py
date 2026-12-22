"""Interface de linha de comando do laboratório de evidências fictícias."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sqlite3
import sys

from typing import Any

from .ledger import Ledger, LedgerError


def password(env: str, prompt: str, confirm: bool = False) -> str:
    if env in os.environ:
        return os.environ[env]
    # Sem terminal, use uma variável de ambiente de teste. Não peça uma senha
    # por entrada redirecionada, pois getpass pode acabar exibindo o texto.
    # No Windows, NUL pode parecer um dispositivo de terminal. Uma saída
    # de erro redirecionada também indica que o prompt interativo não é seguro.
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise LedgerError("Informe EVIDENCE_LEDGER_PASSWORD em ambiente automatizado ou use um terminal interativo.")
    value = getpass.getpass(prompt)
    if confirm and value != getpass.getpass("Confirm password: "):
        raise LedgerError("passwords do not match")
    return value


def _unique_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # PT-BR: Evita perder metadados antes da validação de chaves normalizadas.
    # EN: Prevents metadata loss before normalized-key validation.
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise LedgerError("duplicate metadata key")
        result[key] = value
    return result


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description="Local fictional evidence ledger.")
    root.add_argument("--db", default="ledger.db", help="SQLite database path")
    root.add_argument("--user", help="account name for authenticated operations")
    subs = root.add_subparsers(dest="command", required=True)
    init = subs.add_parser("init", help="create a new ledger (never overwrites)")
    init.add_argument("--admin", required=True)
    user = subs.add_parser("add-user", help="create a user (admin only)")
    user.add_argument("username")
    user.add_argument("--role", choices=("admin", "analyst", "viewer"), required=True)
    add = subs.add_parser("register", help="copy and hash a fictional local file")
    add.add_argument("path")
    add.add_argument("--custodian", required=True)
    add.add_argument("--metadata", default="{}", help="JSON object with string values")
    trans = subs.add_parser("transfer", help="record a custody transfer")
    trans.add_argument("evidence_id")
    trans.add_argument("--to", required=True)
    trans.add_argument("--reason", required=True)
    subs.add_parser("list", help="list evidence metadata (without bytes)")
    hist = subs.add_parser("history", help="show audit history")
    hist.add_argument("--evidence-id")
    subs.add_parser("verify", help="verify stored content and history")
    file_check = subs.add_parser("verify-file", help="compare a candidate file with recorded digest")
    file_check.add_argument("evidence_id")
    file_check.add_argument("path")
    subs.add_parser("report", help="export a JSON report to stdout (without evidence bytes)")
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        secret = password("EVIDENCE_LEDGER_PASSWORD", "Password: ", args.command == "init")
        if args.command == "init":
            Ledger.initialize(args.db, args.admin, secret)
            result = {"initialized": True}
        else:
            if not args.user:
                raise LedgerError("--user is required")
            with Ledger(args.db) as ledger:
                token = ledger.authenticate(args.user, secret)
                match args.command:
                    case "add-user":
                        new_secret = password("EVIDENCE_LEDGER_NEW_PASSWORD", "New password: ", True)
                        ledger.add_user(token, args.username, args.role, new_secret)
                        result = {"created": args.username, "role": args.role}
                    case "register":
                        metadata = json.loads(args.metadata, object_pairs_hook=_unique_json_keys)
                        result = ledger.register(token, args.path, args.custodian, metadata)
                    case "transfer":
                        result = ledger.transfer(token, args.evidence_id, args.to, args.reason)
                    case "list":
                        result = ledger.list_evidence(token)
                    case "history":
                        result = ledger.history(token, args.evidence_id)
                    case "verify":
                        result = ledger.verify(token)
                    case "verify-file":
                        result = ledger.verify_file(token, args.evidence_id, args.path)
                    case "report":
                        result = ledger.report(token)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if args.command == "verify" and not result["valid"]:
            return 2
        if args.command == "verify-file" and not result["matches"]:
            return 2
        if args.command == "report" and not result["integrity"]["valid"]:
            return 2
        return 0
    except (KeyboardInterrupt, EOFError):
        print("Operação cancelada: senha não fornecida.", file=sys.stderr)
        return 130
    except (LedgerError, ValueError, OSError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
