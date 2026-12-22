from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from evidence_ledger.ledger import AccessDenied, Ledger, LedgerError, MAX_BYTES


# Senhas fictícias exclusivas de testes para bancos temporários.
PASSWORD = "temporary-test-password"
SOURCE = b"Synthetic evidence for fictional case E-001\n"


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "evidence.db"
        self.source = self.root / "fake.txt"
        self.source.write_bytes(SOURCE)
        Ledger.initialize(self.db, "testadmin", PASSWORD)
        self.ledger = Ledger(self.db)
        self.addCleanup(self.ledger.conn.close)
        self.admin = self.ledger.authenticate("testadmin", PASSWORD)

    def register(self):
        return self.ledger.register(self.admin, self.source, "Evidence desk",
                                    {"case": "FICTIONAL-001", "format": "text"})

    def manipulate_db(self, sql, args=()):
        # A transação não fecha a conexão SQLite; no Windows, o arquivo pode ficar bloqueado.
        with closing(sqlite3.connect(self.db)) as con, con:
            con.execute(sql, args)

    def test_registration_hash_and_no_raw_content_in_report(self):
        record = self.register()
        self.assertEqual(record["sha256"], hashlib.sha256(SOURCE).hexdigest())
        self.assertEqual(record["size"], len(SOURCE))
        self.assertEqual(self.ledger.list_evidence(self.admin), [record])
        result = self.ledger.report(self.admin)
        self.assertTrue(result["integrity"]["valid"])
        self.assertNotIn("content", result["evidence"][0])
        self.assertNotIn(SOURCE.decode().strip(), json.dumps(result))

    def test_custody_transfer(self):
        eid = self.register()["id"]
        self.ledger.transfer(self.admin, eid, "Analyst station", "Technical examination")
        self.assertEqual(self.ledger.list_evidence(self.admin)[0]["custodian"], "Analyst station")
        history = self.ledger.history(self.admin, eid)
        self.assertEqual([event["action"] for event in history],
                         ["evidence.registered", "custody.transferred"])
        self.assertEqual(history[-1]["payload"]["from"], "Evidence desk")
        self.assertTrue(self.ledger.verify(self.admin)["valid"])

    def test_viewer_read_only(self):
        self.ledger.add_user(self.admin, "observer", "viewer", PASSWORD)
        viewer = self.ledger.authenticate("observer", PASSWORD)
        eid = self.register()["id"]
        self.assertEqual(len(self.ledger.list_evidence(viewer)), 1)
        self.assertTrue(self.ledger.verify(viewer)["valid"])
        with self.assertRaises(AccessDenied):
            self.ledger.register(viewer, self.source, "Desk", {})
        with self.assertRaises(AccessDenied):
            self.ledger.transfer(viewer, eid, "Elsewhere", "reason")
        with self.assertRaises(AccessDenied):
            self.ledger.add_user(viewer, "new", "viewer", PASSWORD)

    def test_analyst_access_but_not_user_management(self):
        self.ledger.add_user(self.admin, "operator", "analyst", PASSWORD)
        analyst = self.ledger.authenticate("operator", PASSWORD)
        record = self.ledger.register(analyst, self.source, "Analyst", {})
        self.assertEqual(record["created_by"], "operator")
        with self.assertRaises(AccessDenied):
            self.ledger.add_user(analyst, "new", "viewer", PASSWORD)

    def test_bad_credentials_and_invalid_session(self):
        for name in ("testadmin", "unknown"):
            with self.assertRaises(AccessDenied):
                self.ledger.authenticate(name, "wrong password")
        with self.assertRaises(AccessDenied):
            self.ledger.list_evidence("forged-token")

    def test_payload_tampering_detected_and_writes_blocked(self):
        self.register()
        self.manipulate_db("UPDATE audit SET payload=? WHERE seq=2", ('{"forged": true}',))
        outcome = self.ledger.verify(self.admin)
        self.assertFalse(outcome["valid"])
        self.assertTrue(any("hash" in issue for issue in outcome["issues"]))
        with self.assertRaises(LedgerError):
            self.register()

    def test_content_tampering(self):
        record = self.register()
        self.manipulate_db("UPDATE evidence SET content=? WHERE id=?", (b"changed", record["id"]))
        self.assertFalse(self.ledger.verify(self.admin)["valid"])

    def test_metadata_and_custodian_tampering(self):
        record = self.register()
        self.manipulate_db("UPDATE evidence SET metadata=?, custodian=? WHERE id=?",
                           ('{"case":"changed"}', "Unknown", record["id"]))
        result = self.ledger.verify(self.admin)
        self.assertFalse(result["valid"])
        self.assertTrue(any("audit state" in i for i in result["issues"]))

    def test_truncated_transfer_event_detected(self):
        eid = self.register()["id"]
        self.ledger.transfer(self.admin, eid, "New desk", "transfer")
        self.manipulate_db("DELETE FROM audit WHERE action='custody.transferred'")
        self.assertFalse(self.ledger.verify(self.admin)["valid"])

    def test_missing_evidence_detected(self):
        # As chaves estrangeiras SQLite são por conexão; este teste simula adulteração direta do arquivo.
        self.register()
        self.manipulate_db("DELETE FROM evidence")
        result = self.ledger.verify(self.admin)
        self.assertIn("registered evidence missing from database", result["issues"])

    def test_validation_limits_and_same_custodian(self):
        empty = self.root / "empty.txt"
        empty.write_bytes(b"")
        oversized = self.root / "big.bin"
        with oversized.open("wb") as stream:
            stream.truncate(MAX_BYTES + 1)
        for source in [empty, oversized]:
            with self.assertRaises(LedgerError):
                self.ledger.register(self.admin, source, "Desk", {})
        with self.assertRaises(LedgerError):
            self.ledger.register(self.admin, self.source, "Desk", {"x": 42})
        eid = self.register()["id"]
        with self.assertRaises(LedgerError):
            self.ledger.transfer(self.admin, eid, "Evidence desk", "same")

    def test_duplicate_normalized_metadata_keys_are_rejected(self):
        with self.assertRaises(LedgerError):
            self.ledger.register(self.admin, self.source, "Desk", {"case": "first", " case ": "second"})
        self.assertEqual(self.ledger.list_evidence(self.admin), [])
        self.assertTrue(self.ledger.verify(self.admin)["valid"])

    def test_initialization_refuses_overwrite_and_duplicate_user(self):
        with self.assertRaises(LedgerError):
            Ledger.initialize(self.db, "other", PASSWORD)
        with self.assertRaises(LedgerError):
            self.ledger.add_user(self.admin, "testadmin", "viewer", PASSWORD)
        self.assertTrue(self.ledger.verify(self.admin)["valid"])

    def test_external_file_comparison(self):
        eid = self.register()["id"]
        self.assertTrue(self.ledger.verify_file(self.admin, eid, self.source)["matches"])
        self.source.write_bytes(b"changed source")
        self.assertFalse(self.ledger.verify_file(self.admin, eid, self.source)["matches"])
        # A evidência armazenada não é afetada pela alteração do arquivo original.
        self.assertTrue(self.ledger.verify(self.admin)["valid"])

    def test_external_file_comparison_rejects_directory(self):
        eid = self.register()["id"]
        with self.assertRaisesRegex(LedgerError, "regular file"):
            self.ledger.verify_file(self.admin, eid, self.root)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipe unavailable")
    def test_external_file_comparison_rejects_fifo_without_opening(self):
        eid = self.register()["id"]
        candidate = self.root / "pipe"
        os.mkfifo(candidate)
        with patch.object(Path, "open", side_effect=AssertionError("opened special file")):
            with self.assertRaisesRegex(LedgerError, "regular file"):
                self.ledger.verify_file(self.admin, eid, candidate)

    def test_role_tampering_detected(self):
        self.ledger.add_user(self.admin, "observer", "viewer", PASSWORD)
        self.manipulate_db("UPDATE users SET role='admin' WHERE username='observer'")
        self.assertFalse(self.ledger.verify(self.admin)["valid"])


class CliIntegrationTest(unittest.TestCase):
    def test_terminal_like_input_with_redirected_output(self):
        """O Windows pode considerar NUL um dispositivo de console."""
        from evidence_ledger.__main__ import password
        with patch.dict(os.environ, {}, clear=True), \
             patch("sys.stdin.isatty", return_value=True), \
             patch("sys.stderr.isatty", return_value=False), \
             patch("getpass.getpass") as get_password:
            with self.assertRaises(LedgerError):
                password("EVIDENCE_LEDGER_PASSWORD", "Password: ")
            get_password.assert_not_called()

    def test_noninteractive_password_missing(self):
        """Uma execução automatizada sem senha deve falhar sem traceback."""
        with tempfile.TemporaryDirectory() as directory:
            env = {key: value for key, value in os.environ.items()
                   if key != "EVIDENCE_LEDGER_PASSWORD"}
            db = Path(directory) / "never-created.db"
            result = subprocess.run(
                [sys.executable, "-m", "evidence_ledger", "--db", str(db),
                 "init", "--admin", "demo"],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, timeout=20,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("EVIDENCE_LEDGER_PASSWORD", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertFalse(db.exists())

    def test_cli_rejects_duplicate_metadata_keys_without_mutating_ledger(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            db = root / "ledger.db"
            source = root / "fake.txt"
            source.write_bytes(SOURCE)
            Ledger.initialize(db, "admin", PASSWORD)
            result = subprocess.run(
                [sys.executable, "-m", "evidence_ledger", "--db", str(db),
                 "--user", "admin", "register", str(source), "--custodian", "Desk",
                 "--metadata", '{"case":"first","case":"second"}'],
                capture_output=True, text=True, timeout=20,
                env={**os.environ, "EVIDENCE_LEDGER_PASSWORD": PASSWORD},
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("duplicate metadata key", result.stderr)
            with Ledger(db) as ledger:
                token = ledger.authenticate("admin", PASSWORD)
                self.assertEqual(ledger.list_evidence(token), [])
                self.assertEqual(ledger.verify(token)["event_count"], 1)
                self.assertTrue(ledger.verify(token)["valid"])

    def test_end_to_end_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            db = root / "evidence.db"
            source = root / "fake.txt"
            source.write_bytes(SOURCE)
            env = {**os.environ, "EVIDENCE_LEDGER_PASSWORD": PASSWORD}
            def command(*args, expected=0):
                run = subprocess.run([sys.executable, "-m", "evidence_ledger",
                                      "--db", str(db), *args],
                                     capture_output=True, text=True, env=env)
                self.assertEqual(run.returncode, expected, run.stderr)
                return json.loads(run.stdout) if run.stdout else None
            command("init", "--admin", "admin")
            record = command("--user", "admin", "register", str(source),
                             "--custodian", "Desk")
            eid = record["id"]
            command("--user", "admin", "transfer", eid, "--to", "Analyst",
                    "--reason", "Review")
            report = command("--user", "admin", "report")
            self.assertTrue(report["integrity"]["valid"])
            self.assertEqual(report["evidence"][0]["custodian"], "Analyst")
            with closing(sqlite3.connect(db)) as con, con:
                con.execute("UPDATE evidence SET content=?", (b"tampered",))
            checked = command("--user", "admin", "verify", expected=2)
            self.assertFalse(checked["valid"])


if __name__ == "__main__":
    unittest.main()
