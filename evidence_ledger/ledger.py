"""Local SQLite evidence records and an append-only-by-application audit chain."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

MAX_BYTES = 10 * 1024 * 1024
ROLES = frozenset({"admin", "analyst", "viewer"})
GENESIS = "0" * 64
PBKDF2_ROUNDS = 600_000
USERNAME = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")


class LedgerError(Exception):
    """Expected validation, access or integrity error."""


class AccessDenied(LedgerError):
    """Authentication or authorization failed."""


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _password_hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)


def _text(value: str, label: str, max_length: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_length:
        raise LedgerError(f"{label} must contain 1–{max_length} characters")
    if any(ord(char) < 32 for char in value):
        raise LedgerError(f"{label} cannot contain control characters")
    return value.strip()


def _username(value: str) -> str:
    if not isinstance(value, str) or not USERNAME.fullmatch(value):
        raise LedgerError("username must be 1–40 characters: letters, digits, '.', '_' or '-'")
    return value


def _metadata(value: dict[str, str]) -> dict[str, str]:
    if not isinstance(value, dict) or len(value) > 20:
        raise LedgerError("metadata must be an object with at most 20 string entries")
    result = {}
    for key, val in value.items():
        normalized_key = _text(key, "metadata key", 64)
        # Chaves distintas na entrada não podem substituir uma à outra após o trim.
        if normalized_key in result:
            raise LedgerError("duplicate normalized metadata key")
        result[normalized_key] = _text(val, "metadata value", 500)
    return result


SCHEMA = """
CREATE TABLE users(
    username TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('admin','analyst','viewer')),
    salt BLOB NOT NULL,
    password_hash BLOB NOT NULL
);
CREATE TABLE evidence(
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL CHECK (size > 0),
    content BLOB NOT NULL,
    metadata TEXT NOT NULL,
    custodian TEXT NOT NULL,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL REFERENCES users(username)
);
CREATE TABLE audit(
    seq INTEGER PRIMARY KEY,
    event_time TEXT NOT NULL,
    actor TEXT NOT NULL REFERENCES users(username),
    action TEXT NOT NULL,
    evidence_id TEXT REFERENCES evidence(id),
    payload TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);
"""


class Ledger:
    """Use authenticated, short-lived in-process sessions for command operations.

    OS users with direct access to the SQLite file are outside this access boundary.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        if not self.path.is_file():
            raise LedgerError("ledger not initialized; run init first")
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        self._sessions: dict[str, str] = {}

    @classmethod
    def initialize(cls, path: str | Path, admin: str, password: str) -> None:
        _username(admin)
        cls._validate_password(password)
        path = Path(path)
        if not path.parent.is_dir():
            raise LedgerError("database parent directory does not exist")
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise LedgerError("database already exists; refusing to overwrite") from exc
        os.close(fd)
        try:
            with cls(path) as ledger:
                ledger.conn.executescript(SCHEMA)
                with ledger._write():
                    ledger._insert_user(admin, "admin", password)
                    ledger._append(admin, "user.created", None,
                                   {"username": admin, "role": "admin"})
        except Exception:
            # Se a inicialização falhar, remova somente o arquivo criado por esta operação.
            path.unlink(missing_ok=True)
            raise

    def __enter__(self) -> Ledger:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.conn.close()
        self._sessions.clear()

    @staticmethod
    def _validate_password(password: str) -> None:
        if not isinstance(password, str) or not 12 <= len(password) <= 256:
            raise LedgerError("password must contain 12–256 characters")

    @contextmanager
    def _write(self) -> Iterator[None]:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.conn.rollback()
            raise
        else:
            self.conn.commit()

    def _insert_user(self, username: str, role: str, password: str) -> None:
        _username(username)
        if role not in ROLES:
            raise LedgerError("unknown role")
        self._validate_password(password)
        salt = secrets.token_bytes(16)
        try:
            self.conn.execute("INSERT INTO users VALUES (?, ?, ?, ?)",
                              (username, role, salt, _password_hash(password, salt)))
        except sqlite3.IntegrityError as exc:
            raise LedgerError("username already exists") from exc

    def authenticate(self, username: str, password: str) -> str:
        if not isinstance(password, str) or len(password) > 256:
            raise AccessDenied("invalid credentials")
        record = self.conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        salt = record["salt"] if record else b"\0" * 16
        expected = record["password_hash"] if record else b"\0" * 32
        valid = hmac.compare_digest(_password_hash(password, salt), expected)
        if not record or not valid:
            raise AccessDenied("invalid credentials")
        token = secrets.token_urlsafe(32)
        self._sessions[token] = username
        return token

    def _require(self, token: str, roles: frozenset[str] = ROLES) -> str:
        username = self._sessions.get(token)
        record = self.conn.execute("SELECT role FROM users WHERE username=?", (username,)).fetchone()
        if record is None or record["role"] not in roles:
            raise AccessDenied("operation not allowed")
        return username

    @staticmethod
    def _event_document(seq: int, event_time: str, actor: str, action: str,
                        evidence_id: str | None, payload: dict,
                        previous_hash: str) -> dict:
        return {"seq": seq, "event_time": event_time, "actor": actor, "action": action,
                "evidence_id": evidence_id, "payload": payload, "previous_hash": previous_hash}

    def _append(self, actor: str, action: str, evidence_id: str | None, payload: dict) -> None:
        row = self.conn.execute("SELECT seq,event_hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        seq, previous = (row["seq"] + 1, row["event_hash"]) if row else (1, GENESIS)
        timestamp = utc_now()
        envelope = self._event_document(seq, timestamp, actor, action, evidence_id, payload, previous)
        self.conn.execute("INSERT INTO audit VALUES (?,?,?,?,?,?,?,?)",
                          (seq, timestamp, actor, action, evidence_id, canonical(payload), previous,
                           digest(canonical(envelope).encode("utf-8"))))

    def _require_integrity(self) -> None:
        if not self._verify()["valid"]:
            raise LedgerError("ledger integrity checks failed; preserve database and investigate")

    def add_user(self, token: str, username: str, role: str, password: str) -> None:
        actor = self._require(token, frozenset({"admin"}))
        with self._write():
            self._require_integrity()
            self._insert_user(username, role, password)
            self._append(actor, "user.created", None, {"username": username, "role": role})

    def register(self, token: str, source: str | Path, custodian: str,
                 metadata: dict[str, str]) -> dict:
        actor = self._require(token, frozenset({"admin", "analyst"}))
        source = Path(source)
        name = _text(source.name, "file name", 255)
        if "\\" in name or not source.is_file():
            raise LedgerError("select a local regular file")
        custodian = _text(custodian, "custodian", 120)
        metadata = _metadata(metadata)
        # Leia no máximo um byte além do limite permitido, mesmo se o arquivo aumentar.
        with source.open("rb") as stream:
            content = stream.read(MAX_BYTES + 1)
        if not 0 < len(content) <= MAX_BYTES:
            raise LedgerError("evidence must be nonempty and at most 10 MiB")
        evidence_id = str(uuid.uuid4())
        record = {"id": evidence_id, "name": name, "sha256": digest(content),
                  "size": len(content), "metadata": metadata, "custodian": custodian,
                  "created_at": utc_now(), "created_by": actor}
        with self._write():
            self._require_integrity()
            self.conn.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?,?)",
                              (evidence_id, name, record["sha256"], record["size"], content,
                               canonical(metadata), custodian, record["created_at"], actor))
            self._append(actor, "evidence.registered", evidence_id, record)
        return record

    def _record(self, evidence_id: str) -> sqlite3.Row:
        row = self.conn.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
        if not row:
            raise LedgerError("evidence not found")
        return row

    @staticmethod
    def _public_record(row: sqlite3.Row) -> dict:
        data = dict(row)
        data.pop("content", None)
        data["metadata"] = json.loads(data["metadata"])
        return data

    def transfer(self, token: str, evidence_id: str, custodian: str, reason: str) -> dict:
        actor = self._require(token, frozenset({"admin", "analyst"}))
        custodian = _text(custodian, "custodian", 120)
        reason = _text(reason, "reason", 500)
        with self._write():
            row = self._record(evidence_id)
            if row["custodian"] == custodian:
                raise LedgerError("new custodian must differ")
            # Bloqueie a transferência quando houver inconsistência nos registros ou na trilha de auditoria.
            self._require_integrity()
            payload = {"from": row["custodian"], "to": custodian, "reason": reason}
            self.conn.execute("UPDATE evidence SET custodian=? WHERE id=?", (custodian, evidence_id))
            self._append(actor, "custody.transferred", evidence_id, payload)
            return payload

    def list_evidence(self, token: str) -> list[dict]:
        self._require(token)
        return [self._public_record(row) for row in self.conn.execute(
            "SELECT id,name,sha256,size,metadata,custodian,created_at,created_by FROM evidence "
            "ORDER BY created_at,id")]

    def history(self, token: str, evidence_id: str | None = None) -> list[dict]:
        self._require(token)
        query, args = "SELECT * FROM audit", ()
        if evidence_id is not None:
            self._record(evidence_id)
            query, args = query + " WHERE evidence_id=?", (evidence_id,)
        return [{**dict(row), "payload": json.loads(row["payload"])}
                for row in self.conn.execute(query + " ORDER BY seq", args)]

    def _verify(self) -> dict:
        issues: list[str] = []
        previous, seq = GENESIS, 0
        evidence_states: dict[str, dict] = {}
        users: dict[str, str] = {}
        for row in self.conn.execute("SELECT * FROM audit ORDER BY seq"):
            seq += 1
            entry = dict(row)
            label = f"event {entry['seq']}"
            if entry["seq"] != seq or entry["previous_hash"] != previous:
                issues.append(f"{label}: broken sequence or previous hash")
            try:
                payload = json.loads(entry["payload"])
                envelope = self._event_document(entry["seq"], entry["event_time"], entry["actor"],
                                                entry["action"], entry["evidence_id"], payload,
                                                entry["previous_hash"])
                calculated = digest(canonical(envelope).encode("utf-8"))
                if not hmac.compare_digest(calculated, entry["event_hash"]):
                    issues.append(f"{label}: unexpected hash")
                eid = entry["evidence_id"]
                if entry["action"] == "evidence.registered":
                    if eid in evidence_states or payload["id"] != eid:
                        issues.append(f"{label}: inconsistent registration")
                    evidence_states[eid] = dict(payload)
                elif entry["action"] == "custody.transferred":
                    if eid not in evidence_states or evidence_states[eid]["custodian"] != payload["from"]:
                        issues.append(f"{label}: inconsistent custody")
                    else:
                        evidence_states[eid]["custodian"] = payload["to"]
                elif entry["action"] == "user.created":
                    if payload["username"] in users or payload["role"] not in ROLES:
                        issues.append(f"{label}: inconsistent user creation")
                    users[payload["username"]] = payload["role"]
                else:
                    issues.append(f"{label}: unknown action")
            except (ValueError, TypeError, KeyError):
                issues.append(f"{label}: invalid event payload")
            previous = entry["event_hash"]
        if seq == 0:
            issues.append("audit chain is empty")
        rows = 0
        for row in self.conn.execute("SELECT * FROM evidence"):
            rows += 1
            eid = row["id"]
            if (not isinstance(row["content"], bytes) or len(row["content"]) != row["size"]
                    or digest(row["content"]) != row["sha256"]):
                issues.append(f"{eid}: content or size does not match recorded SHA-256")
            try:
                if evidence_states.pop(eid, None) != self._public_record(row):
                    issues.append(f"{eid}: metadata, hash or custodian differs from audit state")
            except (ValueError, TypeError):
                issues.append(f"{eid}: invalid metadata")
        if evidence_states:
            issues.append("registered evidence missing from database")
        current_users = {row["username"]: row["role"] for row in self.conn.execute(
            "SELECT username,role FROM users")}
        if current_users != users:
            issues.append("user roster or roles differ from audit state")
        return {"valid": not issues, "evidence_count": rows, "event_count": seq,
                "head_sha256": previous, "issues": issues,
                "verified_at": utc_now()}

    def verify(self, token: str) -> dict:
        self._require(token)
        # Uma única transação de leitura mantém a visão consistente do banco SQLite.
        self.conn.execute("BEGIN")
        try:
            return self._verify()
        finally:
            self.conn.rollback()

    def verify_file(self, token: str, evidence_id: str, candidate: str | Path) -> dict:
        self._require(token)
        row = self._record(evidence_id)
        candidate = Path(candidate)
        # PT-BR: Não abra dispositivos ou pipes durante a comparação.
        # EN: Avoid opening devices or pipes during comparison.
        if not candidate.is_file():
            raise LedgerError("select a local regular file")
        with candidate.open("rb") as source:
            content = source.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES:
            raise LedgerError("candidate must be at most 10 MiB")
        actual = digest(content)
        return {"evidence_id": evidence_id, "expected_sha256": row["sha256"],
                "candidate_sha256": actual,
                "matches": actual == row["sha256"] and len(content) == row["size"],
                "warning": "Comparison only; run verify to inspect complete ledger integrity."}

    def report(self, token: str) -> dict:
        actor = self._require(token)
        self.conn.execute("BEGIN")
        try:
            return {"schema_version": 1, "generated_at": utc_now(), "generated_by": actor,
                    "integrity": self._verify(), "evidence": self.list_evidence(token),
                    "audit": self.history(token),
                    "warning": "Demonstration only: not a legal certification or independently anchored proof."}
        finally:
            self.conn.rollback()
