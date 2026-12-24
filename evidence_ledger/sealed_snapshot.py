"""Synthetic-only evidence snapshot: AES-GCM encryption and independent HMAC anchor.
This protects a copy, not the live SQLite database. The anchor and its key must be
stored separately from the encrypted snapshot. It does not prove legal admissibility.
Install cryptography in a local virtual environment. Run this module --help.
"""
from __future__ import annotations
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAX = 10 * 1024 * 1024
MAGIC = b"ELSNAP1"
def read_bounded(path,limit):
    with Path(path).open("rb") as stream:
        data=stream.read(limit+1)
    if len(data)>limit: raise ValueError("File exceeds lab size limit")
    return data

def write_new(path,data):
    # Exclusive creation avoids silently replacing evidence or keys.
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as stream:
        stream.write(data)

def key(path):
    value=read_bounded(path,32)
    if len(value)!=32: raise ValueError("Expected 32-byte key")
    if os.name=="posix" and Path(path).stat().st_mode & 0o077:
        raise ValueError("Key file permissions must be owner-only")
    return value

def init_keys(encryption_key,anchor_key):
    if Path(encryption_key).resolve()==Path(anchor_key).resolve(): raise ValueError("Use distinct paths")
    write_new(encryption_key,secrets.token_bytes(32))
    write_new(anchor_key,secrets.token_bytes(32))

def seal(source,snapshot,anchor,encryption_key,anchor_key):
    data=read_bounded(source,MAX)
    if not data: raise ValueError("No empty snapshots")
    encrypt,sign=key(encryption_key),key(anchor_key)
    if hmac.compare_digest(encrypt,sign): raise ValueError("Use independent keys")
    nonce=secrets.token_bytes(12)
    payload=MAGIC+nonce+AESGCM(encrypt).encrypt(nonce,data,MAGIC)
    digest=hashlib.sha256(payload).hexdigest()
    record={"version":1,"encrypted_sha256":digest,"hmac_sha256":hmac.new(sign,digest.encode("ascii"),hashlib.sha256).hexdigest()}
    write_new(snapshot,payload)
    write_new(anchor,json.dumps(record,sort_keys=True).encode("utf-8"))

def restore(snapshot,anchor,destination,encryption_key,anchor_key):
    payload=read_bounded(snapshot,MAX+64)
    record=json.loads(read_bounded(anchor,1024))
    digest=hashlib.sha256(payload).hexdigest()
    expected=hmac.new(key(anchor_key),digest.encode("ascii"),hashlib.sha256).hexdigest()
    if not isinstance(record,dict) or record.get("version")!=1 or record.get("encrypted_sha256")!=digest or not isinstance(record.get("hmac_sha256"),str) or not hmac.compare_digest(expected,record["hmac_sha256"]):
        raise ValueError("Independent anchor mismatch")
    if not payload.startswith(MAGIC): raise ValueError("Unknown snapshot version")
    offset=len(MAGIC)
    data=AESGCM(key(encryption_key)).decrypt(payload[offset:offset+12],payload[offset+12:],MAGIC)
    write_new(destination,data)

class Tests(unittest.TestCase):
    def test_roundtrip_and_tamper(self):
        with tempfile.TemporaryDirectory() as area:
            p=Path(area);src=p/"sample";src.write_bytes(b"fictional evidence");enc=p/"enc.key";ak=p/"anchor.key";snap=p/"sealed";anchor=p/"independent.json"
            init_keys(enc,ak);seal(src,snap,anchor,enc,ak)
            self.assertNotIn(src.read_bytes(),snap.read_bytes())
            restore(snap,anchor,p/"restored",enc,ak)
            self.assertEqual((p/"restored").read_bytes(),src.read_bytes())
            snap.write_bytes(snap.read_bytes()[:-1]+bytes([snap.read_bytes()[-1]^1]))
            with self.assertRaises(ValueError):restore(snap,anchor,p/"bad",enc,ak)
            self.assertFalse((p/"bad").exists())
    def test_wrong_key_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as area:
            p=Path(area);src=p/"sample";src.write_bytes(b"synthetic");enc=p/"enc";ak=p/"ak";snap=p/"snap";anchor=p/"anchor"
            init_keys(enc,ak);seal(src,snap,anchor,enc,ak)
            write_new(p/"wrong",secrets.token_bytes(32))
            with self.assertRaises(InvalidTag):restore(snap,anchor,p/"wrong-output",p/"wrong",ak)
            with self.assertRaises(FileExistsError):restore(snap,anchor,src,enc,ak)
            self.assertEqual(src.read_bytes(),b"synthetic")

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="command",required=True)
    init=sub.add_parser("init-keys");init.add_argument("encryption_key");init.add_argument("anchor_key")
    for name in ("seal","restore"):
        cmd=sub.add_parser(name)
        for field in (("source","snapshot","anchor","encryption_key","anchor_key") if name=="seal" else ("snapshot","anchor","destination","encryption_key","anchor_key")): cmd.add_argument(field)
    sub.add_parser("self-test")
    args=parser.parse_args()
    if args.command=="self-test": unittest.main(argv=["sealed_snapshot"])
    else:
        kwargs=vars(args).copy();kwargs.pop("command")
        try: {"init-keys":init_keys,"seal":seal,"restore":restore}[args.command](**kwargs)
        except (OSError,ValueError,InvalidTag) as exc: parser.exit(1,f"Operation failed: {type(exc).__name__}\n")
