"""Synthetic code-signature structures; no signer, keys, or trust assertions."""

import hashlib
import struct
import unittest

from online.signature import inspect_signature
from online.inspect_framework import inspect_binary


INFO = b"synthetic plist bytes"
CODE = b"a" * 5000


def directory(code=CODE, hash_type=2, pre_encryption=True, ordinary_mismatch=False):
    algorithm = {1: "sha1", 2: "sha256"}[hash_type]
    digest = lambda value: hashlib.new(algorithm, value).digest()
    hash_size = len(digest(b""))
    hashes = [digest(code[start:start + 4096]) for start in range(0, len(code), 4096)]
    pre_offset = 128 if pre_encryption else 0
    hash_offset = 128 + (len(hashes) * hash_size if pre_encryption else 0) + hash_size
    size = hash_offset + len(hashes) * hash_size
    blob = bytearray(size)
    struct.pack_into(">9I", blob, 0, 0xFADE0C02, size, 0x20500, 0, hash_offset, 96, 1, len(hashes), len(code))
    struct.pack_into(">4B", blob, 36, hash_size, hash_type, 0, 12)
    struct.pack_into(">I", blob, 92, pre_offset)
    blob[96:101] = b"test\0"
    if pre_encryption:
        blob[pre_offset:pre_offset + len(hashes) * hash_size] = b"".join(hashes)
    blob[hash_offset - hash_size:hash_offset] = digest(INFO)
    blob[hash_offset:] = b"".join(hashes)
    if ordinary_mismatch:
        blob[hash_offset] ^= 1
    return blob


def signature(directories):
    offset = 12 + len(directories) * 8
    result = struct.pack(">3I", 0xFADE0CC0, offset + sum(len(blob) for _, blob in directories), len(directories))
    for slot, blob in directories:
        result += struct.pack(">2I", slot, offset)
        offset += len(blob)
    return result + b"".join(blob for _, blob in directories)


def inspect(directories, code=CODE, info=INFO):
    embedded = signature(directories)
    return inspect_signature(code + embedded, len(code), len(embedded), info)


class SignatureTests(unittest.TestCase):
    def test_code_signature_command_and_universal_slice_offsets(self):
        signature_size = len(signature([(0, directory())]))
        header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, 2, 40, 0, 0)
        commands = struct.pack("<6I", 0x32, 24, 7, 12 << 16, 12 << 16, 0)
        commands += struct.pack("<4I", 0x1D, 16, len(CODE), signature_size)
        code = header + commands + b"\0" * (len(CODE) - len(header) - len(commands))
        binary = code + signature([(0, directory(code=code))])
        expected = inspect_binary(binary, INFO)[0]
        self.assertTrue(expected["ios_simulator_slice"])
        self.assertEqual(expected["embedded_signature"]["code_directories"][0]["ordinary_code_hash_mismatches"], 0)
        for endian in ("<", ">"):
            for fat64 in (False, True):
                fat = struct.pack(endian + "2I", 0xCAFEBABF if fat64 else 0xCAFEBABE, 1)
                values = [0x0100000C, 0, 64, len(binary), 6] + ([0] if fat64 else [])
                fat += struct.pack(endian + ("2I2Q2I" if fat64 else "5I"), *values)
                fat += b"\0" * (64 - len(fat)) + binary
                self.assertEqual(inspect_binary(fat, INFO)[0], expected)

    def test_unsigned_status_never_claims_trust(self):
        result = inspect_signature(CODE, None, 0)
        self.assertEqual(result["status"], "not-present")
        self.assertFalse(result["cryptographic_trust_verified"])

    def test_sha1_and_sha256_partial_last_page_and_plist_hash(self):
        for algorithm in (1, 2):
            result = inspect([(0, directory(hash_type=algorithm))])
            self.assertEqual(result["status"], "hash-comparisons-complete")
            comparison = result["code_directories"][0]
            self.assertEqual(comparison["code_slots"], 2)
            self.assertEqual(comparison["ordinary_code_hash_mismatches"], 0)
            self.assertEqual(comparison["pre_encryption_code_hash_mismatches"], 0)
            self.assertEqual(comparison["info_plist_hash"], "match")
            self.assertFalse(result["cryptographic_trust_verified"])

    def test_ordinary_and_pre_encryption_tables_are_independent(self):
        result = inspect([(0, directory(ordinary_mismatch=True))], info=b"changed plist")
        comparison = result["code_directories"][0]
        self.assertEqual(comparison["ordinary_code_hash_mismatches"], 1)
        self.assertEqual(comparison["pre_encryption_code_hash_mismatches"], 0)
        self.assertEqual(comparison["info_plist_hash"], "mismatch")

    def test_primary_and_alternate_are_compared(self):
        result = inspect([(0, directory(hash_type=1)), (0x1000, directory(hash_type=2))])
        self.assertEqual(len(result["code_directories"]), 2)

    def test_no_pre_encryption_table_and_no_plist_input(self):
        result = inspect([(0, directory(pre_encryption=False))], info=None)
        comparison = result["code_directories"][0]
        self.assertIsNone(comparison["pre_encryption_code_hash_mismatches"])
        self.assertEqual(comparison["info_plist_hash"], "not-supplied")

    def test_unsupported_hash_scatter_and_zero_coverage_are_explicit(self):
        for offset, fmt, value in ((37, ">B", 99), (44, ">I", 1), (32, ">I", 0)):
            blob = directory()
            struct.pack_into(fmt, blob, offset, value)
            self.assertEqual(inspect([(0, blob)])["status"], "unsupported-layout")

    def test_malformed_hash_tables_and_conflicting_limits(self):
        for offset, fmt, value in ((16, ">I", 1), (28, ">I", 0xFFFF), (36, ">B", 1), (56, ">Q", 1234), (92, ">I", 128 + 64 + 32)):
            blob = directory()
            struct.pack_into(fmt, blob, offset, value)
            self.assertEqual(inspect([(0, blob)])["status"], "malformed")

    def test_missing_corrupt_duplicate_and_unexpected_primary_slots(self):
        corrupt = directory()
        struct.pack_into(">I", corrupt, 0, 0x12345678)
        for entries in (
            [(0x1000, directory())],
            [(1234, directory())],
            [(0, corrupt), (0x1000, directory())],
            [(0, directory()), (0x1000, corrupt)],
            [(0, directory()), (0, directory())],
            [(0, directory()), (1234, directory())],
        ):
            self.assertEqual(inspect(entries)["status"], "malformed")

    def test_truncation_bad_index_and_out_of_bounds_signature(self):
        embedded = bytearray(signature([(0, directory())]))
        struct.pack_into(">I", embedded, 16, 4)
        cases = [
            (CODE + embedded, len(CODE), len(embedded)),
            (CODE, len(CODE), 12),
            (CODE, -1, 12),
            (CODE + embedded[:-1], len(CODE), len(embedded) - 1),
        ]
        for code, offset, size in cases:
            self.assertEqual(inspect_signature(code, offset, size)["status"], "malformed")


if __name__ == "__main__":
    unittest.main()
