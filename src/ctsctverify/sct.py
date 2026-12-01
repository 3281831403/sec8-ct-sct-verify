"""Signed Certificate Timestamp list verification.

A timestamp list is a two byte total length followed by length prefixed SCT
items.  An item carries the one byte version, the thirty two byte log id, the
eight byte timestamp, the length prefixed extensions and the signature block.
The signed data is the version, the signature type byte, the timestamp, the
entry type, the length prefixed certificate and the raw extension bytes; the
log signature in this exercise is the shake hash of the log id and that signed
data, so a verifier can recompute it without holding a private key.
"""

from __future__ import annotations

import hashlib

VERSION_V1 = 0
SIGNATURE_TYPE = 0
ENTRY_TYPE_X509 = 0
HASH_SHA256 = 4
SIG_ECDSA = 3
LOG_ID_LEN = 32
SIG_LEN = 32
ERROR = "invalid sct"


def _xof(label, data, size):
    return hashlib.shake_128(label + b"|" + data).digest(size)


def default_policy(logs=(), now=0, max_age=86400, future_skew=300):
    """A verification policy naming the logs that may countersign."""
    return {
        "logs": set(bytes(log) for log in logs),
        "now": int(now),
        "max_age": int(max_age),
        "future_skew": int(future_skew),
    }


def encode_sct(log_id, timestamp, certificate, extensions=b"", version=VERSION_V1, hash_alg=HASH_SHA256, sig_alg=SIG_ECDSA):
    """Build one SCT item, with the signature the log would produce."""
    log = bytes(log_id)
    if len(log) != LOG_ID_LEN:
        raise ValueError(ERROR)
    ext = bytes(extensions)
    if len(ext) > 0xFFFF:
        raise ValueError(ERROR)
    item = {
        "version": int(version),
        "log_id": log,
        "timestamp": int(timestamp),
        "extensions": ext,
        "hash_alg": int(hash_alg),
        "sig_alg": int(sig_alg),
    }
    signature = _xof(b"sct-sig", log + _signed_bytes(item, bytes(certificate)), SIG_LEN)
    return _item_bytes(item, signature)


def _item_bytes(item, signature):
    return (
        bytes([item["version"] & 0xFF])
        + item["log_id"]
        + int(item["timestamp"]).to_bytes(8, "big")
        + len(item["extensions"]).to_bytes(2, "big")
        + item["extensions"]
        + bytes([item["hash_alg"] & 0xFF, item["sig_alg"] & 0xFF])
        + len(signature).to_bytes(2, "big")
        + signature
    )


def signed_data(sct, certificate):
    """The bytes the log signature covers for an x509 entry."""
    cert = bytes(certificate)
    return (
        bytes([int(sct["version"]) & 0xFF, SIGNATURE_TYPE])
        + int(sct["timestamp"]).to_bytes(8, "big")
        + ENTRY_TYPE_X509.to_bytes(2, "big")
        + len(cert).to_bytes(2, "big")
        + cert
        + bytes(sct["extensions"])
    )


def encode_sct_list(items):
    """Frame several SCT items under one two byte total length."""
    body = b""
    for item in items:
        body += len(item).to_bytes(2, "big") + bytes(item)
    return len(body).to_bytes(2, "big") + body


def decode_sct_list(raw):
    """Parse the list, returning one dictionary per item."""
    data = bytes(raw)
    if len(data) < 2:
        raise ValueError(ERROR)
    total = int.from_bytes(data[:2], "big")
    # The declared length must cover the frame exactly: an empty list is not
    # legal and trailing bytes must not be parsed as another item.
    if total == 0 or total != len(data) - 2:
        raise ValueError(ERROR)
    items = []
    pos = 2
    end = 2 + total
    while pos < end:
        if pos + 2 > end:
            raise ValueError(ERROR)
        length = int.from_bytes(data[pos : pos + 2], "big")
        pos += 2
        if pos + length > end or length == 0:
            raise ValueError(ERROR)
        items.append(_parse_item(data[pos : pos + length]))
        pos += length
    if pos != end:
        raise ValueError(ERROR)
    return items


def _parse_item(blob):
    data = bytes(blob)
    if len(data) < 1 + LOG_ID_LEN + 8 + 2:
        raise ValueError(ERROR)
    version = data[0]
    log_id = data[1 : 1 + LOG_ID_LEN]
    # The log id occupies the full thirty two bytes, so the timestamp starts
    # at the thirty third byte.
    timestamp = int.from_bytes(data[33:41], "big")
    ext_len = int.from_bytes(data[41:43], "big")
    pos = 43
    if pos + ext_len > len(data):
        raise ValueError(ERROR)
    extensions = data[pos : pos + ext_len]
    pos += ext_len
    if pos + 4 > len(data):
        raise ValueError(ERROR)
    hash_alg = data[pos]
    sig_alg = data[pos + 1]
    sig_len = int.from_bytes(data[pos + 2 : pos + 4], "big")
    pos += 4
    if pos + sig_len > len(data):
        raise ValueError(ERROR)
    signature = data[pos : pos + sig_len]
    pos += sig_len
    if pos < len(data):
        raise ValueError(ERROR)
    return {
        "version": version,
        "log_id": log_id,
        "timestamp": timestamp,
        "extensions": extensions,
        "hash_alg": hash_alg,
        "sig_alg": sig_alg,
        "signature": signature,
    }


def _signed_bytes(item, certificate):
    return signed_data(item, certificate)


def verify_sct(certificate, sct, policy, seen=None):
    """Run one SCT through the stages and report where it stopped.

    ``seen`` holds the log ids already accepted earlier in the same list, so
    a second SCT from the same log is refused as a duplicate.
    """
    result = {
        "valid": False,
        "stage": "parse_item",
        "reason": "",
        "log_id": None,
        "timestamp": None,
    }
    if not isinstance(sct, dict):
        result["reason"] = "malformed_sct"
        return result
    version = int(sct.get("version", -1))
    if version != VERSION_V1:
        result["reason"] = "bad_version"
        return result
    log_id = bytes(sct.get("log_id", b""))
    if len(log_id) != LOG_ID_LEN:
        result["reason"] = "bad_log_id"
        return result
    if int(sct.get("hash_alg", -1)) != HASH_SHA256 or int(sct.get("sig_alg", -1)) != SIG_ECDSA:
        result["reason"] = "bad_algorithm"
        return result
    result["log_id"] = log_id
    result["timestamp"] = int(sct.get("timestamp", 0))
    signature = bytes(sct.get("signature", b""))
    if len(signature) != SIG_LEN:
        result["reason"] = "bad_signature"
        return result
    result["stage"] = "timestamp"
    now = int(policy["now"])
    if result["timestamp"] < now - int(policy["max_age"]):
        result["reason"] = "timestamp_stale"
        return result
    if result["timestamp"] > now + int(policy["future_skew"]):
        result["reason"] = "timestamp_future"
        return result
    result["stage"] = "policy"
    if seen is not None and log_id in seen:
        result["reason"] = "duplicate_log"
        return result
    if log_id not in set(policy["logs"]):
        result["reason"] = "unknown_log"
        return result
    result["stage"] = "signature"
    expected = _xof(b"sct-sig", log_id + signed_data(sct, certificate), SIG_LEN)
    if expected != signature:
        result["reason"] = "bad_signature"
        return result
    result["valid"] = True
    result["stage"] = "settle"
    return result


def open_sct_session(certificate, raw_list, policy):
    """Verify a whole SCT list, refusing duplicates and unknown logs."""
    stages = ["parse_list", "parse_item", "timestamp", "policy", "signature", "settle"]
    result = {
        "valid": False,
        "stage": "parse_list",
        "reason": "",
        "count": 0,
        "log_ids": [],
        "stages": ["parse_list"],
        "results": [],
    }
    try:
        items = decode_sct_list(raw_list)
    except ValueError:
        result["reason"] = "malformed_list"
        return result
    result["stage"] = "parse_item"
    result["count"] = len(items)
    seen = set()
    log_ids = []
    for item in items:
        outcome = verify_sct(certificate, item, policy, seen)
        if not outcome["valid"]:
            # Fail fast and roll back: no outcome in the output may keep a
            # passing mark once the list is refused.
            for previous in result["results"]:
                previous["valid"] = False
            result["results"].append(outcome)
            result["reason"] = outcome["reason"]
            result["stage"] = outcome["stage"]
            result["stages"] = stages
            return result
        result["results"].append(outcome)
        seen.add(outcome["log_id"])
        log_ids.append(outcome["log_id"])
    result["log_ids"] = log_ids
    result["valid"] = True
    result["stage"] = "settle"
    result["stages"] = stages
    return result