#!/usr/bin/env python3
"""Unit tests for run_bench.py helpers (mint_jwt pwd claim handling)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

BENCH_DIR = pathlib.Path(__file__).resolve().parent
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import run_bench


def _decode_jwt(token: str, key: bytes) -> tuple[dict, dict]:
    parts = token.split(".")
    assert len(parts) == 3, f"expected 3 JWT segments, got {len(parts)}"
    header_b64, payload_b64, sig_b64 = parts
    expected_sig = base64.urlsafe_b64encode(
        hmac.new(key, f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
    ).decode().rstrip("=")
    assert hmac.compare_digest(sig_b64, expected_sig), "invalid HS256 signature"

    def unb64(seg: str) -> dict:
        pad = "=" * ((4 - len(seg) % 4) % 4)
        return json.loads(base64.urlsafe_b64decode(seg + pad).decode())

    return unb64(header_b64), unb64(payload_b64)


class MintJWTTests(unittest.TestCase):
    def _write_key(self, tmp: str, secret: bytes = b"test-jwt-signing-secret\n") -> pathlib.Path:
        p = pathlib.Path(tmp) / "jwt.key"
        p.write_bytes(secret)
        return p

    def test_default_omits_pwd_claim_for_backward_compat(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = self._write_key(tmp)
            with mock.patch.dict(os.environ, {}, clear=True):
                tok = run_bench.mint_jwt(str(key_path))
            header, claims = _decode_jwt(tok, b"test-jwt-signing-secret")
            self.assertEqual(header, {"alg": "HS256", "typ": "JWT"})
            self.assertEqual(claims["sub"], "ARTEX")
            self.assertNotIn("pwd", claims)

    def test_explicit_zero_omits_pwd_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = self._write_key(tmp)
            with mock.patch.dict(os.environ, {"ARTEX_PWD_VERSION": "5"}, clear=True):
                tok = run_bench.mint_jwt(str(key_path), pwd_version=0)
            _, claims = _decode_jwt(tok, b"test-jwt-signing-secret")
            self.assertNotIn("pwd", claims)

    def test_explicit_pwd_version_sets_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = self._write_key(tmp)
            with mock.patch.dict(os.environ, {}, clear=True):
                tok = run_bench.mint_jwt(str(key_path), pwd_version=2)
            _, claims = _decode_jwt(tok, b"test-jwt-signing-secret")
            self.assertEqual(claims["pwd"], 2)

    def test_env_pwd_version_sets_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = self._write_key(tmp)
            with mock.patch.dict(os.environ, {"ARTEX_PWD_VERSION": "3"}, clear=True):
                tok = run_bench.mint_jwt(str(key_path))
            _, claims = _decode_jwt(tok, b"test-jwt-signing-secret")
            self.assertEqual(claims["pwd"], 3)

    def test_invalid_pwd_version_exits(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = self._write_key(tmp)
            for bad in ("-1", "abc"):
                with mock.patch.dict(os.environ, {"ARTEX_PWD_VERSION": bad}, clear=True):
                    with self.assertRaises(SystemExit):
                        run_bench.mint_jwt(str(key_path))
            with self.assertRaises(SystemExit):
                run_bench.mint_jwt(str(key_path), pwd_version=-2)


if __name__ == "__main__":
    unittest.main()
