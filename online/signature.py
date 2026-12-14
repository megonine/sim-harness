"""Bounded CodeDirectory hash comparisons; this does not verify signing trust."""

import hashlib
import struct


class SignatureFormatError(ValueError):
    pass


def _read(data, offset, fmt):
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        raise SignatureFormatError("Truncated signature structure")
    return struct.unpack_from(fmt, data, offset)


def _directory(blob, executable, signature_offset, slot, info_plist):
    magic, length, version, _, hash_offset, _, special_slots, code_slots, code_limit = _read(blob, 0, ">9I")
    hash_size, hash_type, _, page_exponent = _read(blob, 36, ">4B")
    _read(blob, 40, ">I")
    if magic != 0xFADE0C02 or length != len(blob):
        raise SignatureFormatError("Invalid CodeDirectory header")
    algorithms = {1: ("sha1", 20), 2: ("sha256", 32), 3: ("sha256", 20), 4: ("sha384", 48)}
    result = {"slot": slot, "hash_type": hash_type, "code_slots": code_slots}
    if version < 0x20001 or version > 0x20500:
        return {**result, "status": "unsupported-CodeDirectory-version"}
    if hash_type not in algorithms:
        return {**result, "status": "unsupported-hash-type"}
    algorithm, required_hash_size = algorithms[hash_type]
    if hash_size != required_hash_size or page_exponent > 31:
        raise SignatureFormatError("Invalid CodeDirectory hash or page size")
    header_size = 44
    if version >= 0x20100:
        scatter_offset, = _read(blob, 44, ">I")
        header_size = 48
        if scatter_offset:
            return {**result, "status": "unsupported-scatter-layout"}
    if version >= 0x20200:
        _read(blob, 48, ">I")
        header_size = 52
    if version >= 0x20300:
        extended_limit, = _read(blob, 56, ">Q")
        if extended_limit and code_limit not in (0, 0xFFFFFFFF, extended_limit):
            raise SignatureFormatError("Conflicting CodeDirectory code limits")
        code_limit = extended_limit or code_limit
        header_size = 64
    if version >= 0x20400:
        _read(blob, 64, ">3Q")
        header_size = 88
    pre_offset = 0
    if version >= 0x20500:
        _, pre_offset = _read(blob, 88, ">2I")
        header_size = 96
    if code_limit > signature_offset or code_limit > len(executable):
        raise SignatureFormatError("CodeDirectory code limit is out of bounds")
    if not code_limit or code_limit != signature_offset:
        return {**result, "status": "unsupported-partial-code-coverage"}
    page_size = (1 << page_exponent) if page_exponent else max(code_limit, 1)
    if code_slots != (code_limit + page_size - 1) // page_size:
        raise SignatureFormatError("CodeDirectory page count disagrees with code limit")
    table_start = hash_offset - special_slots * hash_size
    table_end = hash_offset + code_slots * hash_size
    if table_start < header_size or table_end > len(blob):
        raise SignatureFormatError("CodeDirectory hash table is out of bounds")
    if pre_offset:
        pre_end = pre_offset + code_slots * hash_size
        if pre_offset < header_size or pre_end > len(blob) or (pre_offset < table_end and table_start < pre_end):
            raise SignatureFormatError("Invalid or overlapping pre-encryption hash table")

    def mismatches(table_offset):
        count = 0
        for index in range(code_slots):
            start = index * page_size
            digest = hashlib.new(algorithm, executable[start:min(start + page_size, code_limit)]).digest()[:hash_size]
            saved = blob[table_offset + index * hash_size:table_offset + (index + 1) * hash_size]
            count += digest != saved
        return count

    info_status = "not-present" if special_slots < 1 else "not-supplied"
    if special_slots and info_plist is not None:
        saved = blob[hash_offset - hash_size:hash_offset]
        if not any(saved):
            info_status = "not-sealed"
        else:
            digest = hashlib.new(algorithm, info_plist).digest()[:hash_size]
            info_status = "match" if digest == saved else "mismatch"
    return {
        **result,
        "status": "hash-comparisons-complete",
        "hash_algorithm": algorithm,
        "page_size": page_size,
        "ordinary_code_hash_mismatches": mismatches(hash_offset),
        "pre_encryption_code_hash_mismatches": mismatches(pre_offset) if pre_offset else None,
        "info_plist_hash": info_status,
    }


def inspect_signature(executable, offset, size, info_plist=None):
    """Compare stored hashes only; never infer signer validity or tampering."""
    baseline = {"cryptographic_trust_verified": False, "code_directories": []}
    if offset is None:
        return {**baseline, "status": "not-present"}
    try:
        if offset < 0 or size < 12 or offset + size > len(executable):
            raise SignatureFormatError("Embedded signature is out of bounds")
        signature = executable[offset:offset + size]
        magic, length, count = _read(signature, 0, ">3I")
        if magic != 0xFADE0CC0 or length > len(signature) or length < 12 + count * 8:
            raise SignatureFormatError("Invalid signature SuperBlob header")
        signature = signature[:length]
        directories = []
        primary_present = False
        seen_slots = set()
        regions = []
        for index in range(count):
            slot, start = _read(signature, 12 + index * 8, ">2I")
            blob_magic, blob_size = _read(signature, start, ">2I")
            end = start + blob_size
            if slot in seen_slots or start < 12 + count * 8 or blob_size < 8 or end > length:
                raise SignatureFormatError("Invalid signature blob index")
            if any(start < previous_end and previous_start < end for previous_start, previous_end in regions):
                raise SignatureFormatError("Overlapping signature blobs")
            seen_slots.add(slot)
            regions.append((start, end))
            if slot == 0 or 0x1000 <= slot <= 0x1004:
                if blob_magic != 0xFADE0C02:
                    raise SignatureFormatError("CodeDirectory slot has an invalid blob magic")
                primary_present = primary_present or slot == 0
            if blob_magic == 0xFADE0C02:
                if slot != 0 and not 0x1000 <= slot <= 0x1004:
                    raise SignatureFormatError("CodeDirectory occupies an unexpected signature slot")
                directories.append(_directory(signature[start:end], executable, offset, slot, info_plist))
        if not primary_present:
            raise SignatureFormatError("Embedded signature has no primary CodeDirectory")
        return {
            **baseline,
            "status": "hash-comparisons-complete" if directories and all(item["status"] == "hash-comparisons-complete" for item in directories) else "unsupported-layout",
            "code_directories": directories,
        }
    except SignatureFormatError as error:
        return {**baseline, "status": "malformed", "reason": str(error)}
