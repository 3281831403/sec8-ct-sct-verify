"""Public smoke tests for SCT list verification."""

from __future__ import annotations

import hashlib

import pytest

from ctsctverify import (
    LOG_ID_LEN,
    decode_sct_list,
    default_policy,
    encode_sct,
    encode_sct_list,
    open_sct_session,
    signed_data,
    verify_sct,
)

LOG = bytes([0x11]) * LOG_ID_LEN
OTHER_LOG = bytes([0x22]) * LOG_ID_LEN
CERT = b"leaf certificate der"
NOW = 1_000_000


def policy(logs=(LOG,), now=NOW, max_age=86400, future_skew=300):
    return default_policy(logs, now=now, max_age=max_age, future_skew=future_skew)


def item_bytes(version, log, timestamp, extensions, hash_alg=4, sig_alg=3, signature=None, extra=b""):
    signature = b"\x07" * 32 if signature is None else signature
    return (
        bytes([version])
        + log
        + int(timestamp).to_bytes(8, "big")
        + len(extensions).to_bytes(2, "big")
        + extensions
        + bytes([hash_alg, sig_alg])
        + len(signature).to_bytes(2, "big")
        + signature
        + extra
    )


def sign(log, timestamp, certificate, extensions=b""):
    body = {
        "version": 0,
        "log_id": log,
        "timestamp": timestamp,
        "extensions": extensions,
    }
    return hashlib.shake_128(
        b"sct-sig|" + log + signed_data(body, certificate)
    ).digest(32)


def test_list_framing_round_trips() -> None:
    first = encode_sct(LOG, NOW - 10, CERT, b"\x00\x01")
    second = encode_sct(OTHER_LOG, NOW - 20, CERT)
    raw = encode_sct_list([first, second])
    assert int.from_bytes(raw[:2], "big") == len(raw) - 2
    items = decode_sct_list(raw)
    assert len(items) == 2
    assert items[0]["log_id"] == LOG
    assert items[1]["extensions"] == b""
    assert items[0]["hash_alg"] == 4 and items[0]["sig_alg"] == 3
    with pytest.raises(ValueError):
        decode_sct_list(raw + b"\x00")
    with pytest.raises(ValueError):
        decode_sct_list(b"")
    assert verify_sct(CERT, items[0], policy(logs=(LOG, OTHER_LOG)))["valid"] is True


def test_valid_sct_is_accepted() -> None:
    item = encode_sct(LOG, NOW - 30, CERT, b"\x02")
    result = verify_sct(CERT, decode_sct_list(encode_sct_list([item]))[0], policy())
    assert result["valid"] is True
    assert result["stage"] == "settle"
    assert result["log_id"] == LOG
    other = verify_sct(b"another certificate", decode_sct_list(encode_sct_list([item]))[0], policy())
    assert other["valid"] is False
    assert other["reason"] == "bad_signature"


def test_timestamp_window() -> None:
    stale = encode_sct(LOG, NOW - 200000, CERT)
    refused = verify_sct(CERT, decode_sct_list(encode_sct_list([stale]))[0], policy())
    assert refused["valid"] is False
    assert refused["stage"] == "timestamp"
    assert refused["reason"] == "timestamp_stale"
    future = encode_sct(LOG, NOW + 100000, CERT)
    ahead = verify_sct(CERT, decode_sct_list(encode_sct_list([future]))[0], policy())
    assert ahead["valid"] is False
    assert ahead["stage"] == "timestamp"
    assert ahead["reason"] == "timestamp_future"
    fresh = encode_sct(LOG, NOW - 100, CERT)
    assert verify_sct(CERT, decode_sct_list(encode_sct_list([fresh]))[0], policy())[
        "valid"
    ]


def test_log_policy_and_duplicates() -> None:
    known = encode_sct(LOG, NOW - 5, CERT)
    unknown = verify_sct(CERT, decode_sct_list(encode_sct_list([known]))[0], policy(logs=(OTHER_LOG,)))
    assert unknown["valid"] is False
    assert unknown["stage"] == "policy"
    assert unknown["reason"] == "unknown_log"
    session = open_sct_session(CERT, encode_sct_list([known, known]), policy())
    assert session["valid"] is False
    assert session["reason"] == "duplicate_log"
    assert session["stage"] == "policy"
    both = open_sct_session(
        CERT,
        encode_sct_list([known, encode_sct(OTHER_LOG, NOW - 5, CERT)]),
        policy(logs=(LOG, OTHER_LOG)),
    )
    assert both["valid"] is True
    assert len(both["log_ids"]) == 2


def test_version_and_item_tail_are_strict() -> None:
    body = {
        "version": 0,
        "log_id": LOG,
        "timestamp": NOW - 3,
        "extensions": b"",
    }
    signature = sign(LOG, NOW - 3, CERT)
    good = item_bytes(0, LOG, NOW - 3, b"", signature=signature)
    assert verify_sct(CERT, decode_sct_list(encode_sct_list([good]))[0], policy())[
        "valid"
    ]
    with pytest.raises(ValueError):
        decode_sct_list(b"\x00\x00")
    assert signed_data(body, CERT) == signed_data(body, CERT)
    tail = item_bytes(0, LOG, NOW - 3, b"", signature=signature, extra=b"\x00")
    with pytest.raises(ValueError):
        decode_sct_list(encode_sct_list([tail]))