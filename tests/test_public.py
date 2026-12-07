"""Public smoke tests for pinned key verification."""

from __future__ import annotations

import hashlib

import pytest

from certpin import (
    CHAIN_MAX,
    DIGEST_LEN,
    PIN_MAX,
    PIN_MIN,
    SAN_MAX,
    STAGES,
    compile_pins,
    hostname_ok,
    new_ledger,
    open_pin_session,
    parameters,
    spki_digest,
    verify_chain,
)


def cert(subject, issuer, spki, san=("api.example.com",), not_before=10, not_after=100, ca=False):
    return {
        "subject": subject,
        "issuer": issuer,
        "san": list(san),
        "spki": spki,
        "not_before": not_before,
        "not_after": not_after,
        "ca": ca,
    }


LEAF = cert("CN=leaf", "CN=inter", b"leaf-key")
INTER = cert("CN=inter", "CN=root", b"inter-key", san=("inter.example.com",), ca=True)
ROOT = cert("CN=root", "CN=root", b"root-key", san=("root.example.com",), ca=True)
CHAIN = [LEAF, INTER, ROOT]
LEAF_DIGEST = hashlib.sha256(b"leaf-key").hexdigest()
ROOT_DIGEST = hashlib.sha256(b"root-key").hexdigest()
PINS = [{"value": LEAF_DIGEST}]


def test_parameters_and_digest() -> None:
    assert parameters()["stages"] == list(STAGES)
    assert parameters()["digest_len"] == DIGEST_LEN == 64
    assert parameters()["pins"] == [PIN_MIN, PIN_MAX] == [1, 4]
    assert parameters()["chain_max"] == CHAIN_MAX == 4
    assert parameters()["san_max"] == SAN_MAX == 8
    assert spki_digest(LEAF) == LEAF_DIGEST == spki_digest(LEAF).lower()
    assert len(spki_digest(LEAF)) == DIGEST_LEN
    assert spki_digest(LEAF) != spki_digest(INTER)
    with pytest.raises(ValueError):
        spki_digest(cert("CN=x", "CN=y", b""))
    assert hostname_ok("api.example.com", "api.example.com")
    assert hostname_ok("*.example.com", "api.example.com")
    assert not hostname_ok("*.example.com", "a.b.example.com")
    assert not hostname_ok("*.example.com", "example.com")
    assert not hostname_ok("api.example.com", "www.example.com")


def test_pin_compilation() -> None:
    compiled = compile_pins(PINS)
    assert compiled == [{"value": LEAF_DIGEST, "revoked": False}]
    assert compile_pins([{"value": LEAF_DIGEST, "revoked": True}])[0]["revoked"] is True
    with pytest.raises(ValueError):
        compile_pins([])
    with pytest.raises(ValueError):
        compile_pins([{"value": LEAF_DIGEST}] * (PIN_MAX + 1))
    with pytest.raises(ValueError):
        compile_pins([{"value": LEAF_DIGEST[:8]}])
    with pytest.raises(ValueError):
        compile_pins([{"value": LEAF_DIGEST.upper()}])
    with pytest.raises(ValueError):
        compile_pins([{"value": LEAF_DIGEST, "extra": 1}])


def test_chain_validation() -> None:
    assert verify_chain(CHAIN) == [LEAF_DIGEST, spki_digest(INTER), ROOT_DIGEST]
    assert verify_chain([LEAF]) == [LEAF_DIGEST]
    broken = [LEAF, cert("CN=other", "CN=root", b"other-key", ca=True), ROOT]
    with pytest.raises(ValueError):
        verify_chain(broken)
    ca_leaf = [cert("CN=leaf", "CN=inter", b"leaf-key", ca=True), INTER, ROOT]
    with pytest.raises(ValueError):
        verify_chain(ca_leaf)
    with pytest.raises(ValueError):
        verify_chain([])
    with pytest.raises(ValueError):
        verify_chain(CHAIN * 2)


def test_session_accepts_leaf_pin() -> None:
    ledger = new_ledger()
    verdict = open_pin_session(ledger, CHAIN, "api.example.com", PINS, 50)
    assert verdict["state"] == "accepted" and verdict["stage"] == "verdict"
    assert verdict["stages"] == list(STAGES)
    assert verdict["leaf"] == LEAF_DIGEST
    assert ledger["count"] == 1 and ledger["used"] == [verdict["digest"]]
    root_only = open_pin_session(new_ledger(), CHAIN, "api.example.com", [{"value": ROOT_DIGEST}], 50)
    assert (root_only["stage"], root_only["reason"]) == ("policy", "pin_mismatch")


def test_window_revocation_and_replay() -> None:
    assert open_pin_session(new_ledger(), CHAIN, "api.example.com", PINS, 10)["state"] == "accepted"
    assert open_pin_session(new_ledger(), CHAIN, "api.example.com", PINS, 100)["state"] == "accepted"
    assert open_pin_session(new_ledger(), CHAIN, "api.example.com", PINS, 9)["reason"] == "stale"
    assert open_pin_session(new_ledger(), CHAIN, "api.example.com", PINS, 101)["reason"] == "expired"
    revoked = [{"value": LEAF_DIGEST, "revoked": True}]
    assert open_pin_session(new_ledger(), CHAIN, "api.example.com", revoked, 50)["reason"] == "revoked_pin"
    ledger = new_ledger()
    first = open_pin_session(ledger, CHAIN, "api.example.com", PINS, 50)
    assert first["state"] == "accepted"
    replay = open_pin_session(ledger, CHAIN, "api.example.com", PINS, 50)
    assert (replay["stage"], replay["reason"]) == ("verdict", "replay_session")
    assert ledger["count"] == 1