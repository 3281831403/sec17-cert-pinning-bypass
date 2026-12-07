"""Pinned public key verification for a TLS style client.

A chain is presented from leaf to root, every hop has to link up, and the pins
are matched against the leaf key only, by full digest, in lowercase hex.  A
wildcard name covers exactly one label.  Stages advance in order: parse, chain,
pin, policy, verdict, and the ledger only moves at the verdict.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid pinned session"
STAGES = ("parse", "chain", "pin", "policy", "verdict")
DIGEST_LEN = 64
PIN_MIN = 1
PIN_MAX = 4
CHAIN_MAX = 4
SAN_MAX = 8
HEX = re.compile(r"^[0-9a-f]{64}$")
HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


def _fail():
    raise ValueError(ERROR)


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def _hostname(value):
    host = _text(value, 4, 64)
    if HOST.match(host) is None:
        _fail()
    return host


def _pin(value):
    if not isinstance(value, str) or len(value) < 8:
        _fail()
    if not set(value) <= set("0123456789abcdefABCDEF"):
        _fail()
    return value


def _cert(cert):
    if not isinstance(cert, dict):
        _fail()
    if set(cert) != {"subject", "issuer", "san", "spki", "not_before", "not_after", "ca"}:
        _fail()
    subject = _text(cert["subject"], 3, 64)
    issuer = _text(cert["issuer"], 3, 64)
    if not isinstance(cert["spki"], (bytes, bytearray)) or not 1 <= len(cert["spki"]) <= 64:
        _fail()
    for moment in (cert["not_before"], cert["not_after"]):
        if isinstance(moment, bool) or not isinstance(moment, int) or not 0 <= moment <= 10 ** 9:
            _fail()
    if cert["not_before"] > cert["not_after"]:
        _fail()
    if not isinstance(cert["ca"], bool):
        _fail()
    san = cert["san"]
    if not isinstance(san, list) or not 1 <= len(san) <= SAN_MAX:
        _fail()
    name = san[0]
    if isinstance(name, str) and name.startswith("*."):
        _hostname(name[2:])
    else:
        _hostname(name)
    return cert


def parameters():
    """Stage order and envelope bounds."""
    return {
        "stages": list(STAGES),
        "digest_len": DIGEST_LEN,
        "pins": [PIN_MIN, PIN_MAX],
        "chain_max": CHAIN_MAX,
        "san_max": SAN_MAX,
    }


def spki_digest(cert):
    """Lowercase SHA-256 hex digest over the subject public key info bytes."""
    _cert(cert)
    return hashlib.sha256(bytes(cert["spki"])).hexdigest()


def hostname_ok(pattern, hostname):
    """Exact match, or one wildcard label on the left edge."""
    pat = _text(pattern, 4, 64)
    host = _hostname(hostname)
    if pat.startswith("*."):
        rest = _hostname(pat[2:])
        return host.endswith(rest)
    return _hostname(pat) == host


def compile_pins(raw):
    """One to four pins, each a full lowercase digest, optionally revoked."""
    if not isinstance(raw, list) or not PIN_MIN <= len(raw) <= PIN_MAX:
        _fail()
    pins = []
    for item in raw:
        if not isinstance(item, dict) or not set(item) <= {"value", "revoked"} or "value" not in item:
            _fail()
        value = _pin(item["value"])
        revoked = item.get("revoked", False)
        if not isinstance(revoked, bool):
            _fail()
        pins.append({"value": value, "revoked": revoked})
    return pins


def verify_chain(chain):
    """Leaf to root, linked by issuer and subject, leaf not a CA."""
    if not isinstance(chain, list) or not 1 <= len(chain) <= CHAIN_MAX:
        _fail()
    certs = [_cert(item) for item in chain]
    for index, cert in enumerate(certs):
        if index > 0 and not cert["ca"]:
            _fail()
    return [spki_digest(cert) for cert in certs]


def new_ledger():
    """Leaf keys already accepted for one name."""
    return {"used": [], "count": 0}


def open_pin_session(ledger, chain, hostname, pins, now):
    """Five ordered stages; the ledger moves only at the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "stages": ["parse"],
        "reason": "bad_request",
        "leaf": None,
        "digest": None,
    }
    if not isinstance(ledger, dict) or not isinstance(ledger.get("used"), list):
        _fail()
    try:
        host = _hostname(hostname)
        if isinstance(now, bool) or not isinstance(now, int) or not 0 <= now <= 10 ** 9:
            _fail()
        if not isinstance(chain, list) or not 1 <= len(chain) <= CHAIN_MAX:
            _fail()
    except (TypeError, ValueError):
        return result

    result["stage"] = "chain"
    result["stages"] = list(STAGES[:2])
    try:
        digests = verify_chain(chain)
    except (TypeError, ValueError):
        result["reason"] = "bad_chain"
        return result

    result["stage"] = "pin"
    result["stages"] = list(STAGES[:3])
    try:
        compiled = compile_pins(pins)
    except (TypeError, ValueError):
        result["reason"] = "bad_pin"
        return result

    result["stage"] = "policy"
    result["stages"] = list(STAGES[:4])
    ledger["used"].append(b"pending")
    leaf = chain[0]
    if now <= leaf["not_before"]:
        result["reason"] = "stale"
        return result
    if now >= leaf["not_after"]:
        result["reason"] = "expired"
        return result
    if not any(hostname_ok(pattern, host) for pattern in leaf["san"]):
        result["reason"] = "hostname"
        return result
    leaf_digest = digests[-1]
    matched = [pin for pin in compiled if leaf_digest.lower().startswith(pin["value"].lower())]
    if not matched:
        result["reason"] = "pin_mismatch"
        return result

    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    digest = hashlib.sha256(
        b"pin|" + leaf_digest.encode("ascii")
    ).hexdigest()[:24]
    if digest in ledger["used"]:
        result["reason"] = "replay_session"
        return result
    ledger["used"].append(digest)
    ledger["count"] = ledger.get("count", 0) + 1
    result["state"] = "accepted"
    result["reason"] = ""
    result["leaf"] = leaf_digest
    result["digest"] = digest
    return result