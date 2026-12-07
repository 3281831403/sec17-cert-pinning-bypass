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

# A pin is the complete SHA-256 digest: exactly 64 lowercase hex characters.
# Anything shorter, containing uppercase letters or whitespace is a format
# error, never a prefix of a digest.
HEX = re.compile(r"^[0-9a-f]{64}$")
# A DNS name is one or more lowercase labels separated by dots.  Uppercase,
# whitespace, wildcards embedded in a label and other junk fail to match.
HOST = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
# One DNS label (used to prove the wildcard stands for exactly one label).
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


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
    # Strict whole-digest format: 64 lowercase hex characters, nothing else.
    if not isinstance(value, str) or HEX.match(value) is None:
        _fail()
    return value


def _san_name(name):
    """Validate one SAN entry: a plain lowercase name or ``*.left.suffix``."""
    if not isinstance(name, str):
        _fail()
    if name.startswith("*."):
        # The suffix after the wildcard is itself a normal dotted name.
        _hostname(name[2:])
    else:
        _hostname(name)
    return name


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
    # Every SAN is a name that will later participate in matching, so validate
    # all of them up front rather than only the first entry.
    for name in san:
        _san_name(name)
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
    """Exact match, or one wildcard label on the left edge.

    The wildcard may occupy only the leftmost label and never crosses a dot:
    ``*.example.com`` matches ``api.example.com`` but neither
    ``a.b.example.com`` (the star would span two labels) nor bare
    ``example.com`` (there is no left label to substitute).  Comparison is
    case-sensitive after strict lowercase validation; uppercase or malformed
    names are format errors and raise ValueError.
    """
    pat = _text(pattern, 4, 64)
    host = _hostname(hostname)
    if pat.startswith("*."):
        suffix = _hostname(pat[2:])
        boundary = "." + suffix
        if not host.endswith(boundary):
            return False
        # Everything before the label boundary is the single label the star
        # stands for.  It must be non-empty and contain no dot.
        left = host[: -len(boundary)]
        if not left or "." in left or LABEL.match(left) is None:
            return False
        return True
    expected = _hostname(pat)
    return expected == host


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
    """Leaf to root, linked by issuer/subject, leaf not a CA, others are CA.

    Returns the SPKI digests of the hops in presentation order (leaf first).
    Any missing link, wrong CA flag or envelope violation raises ValueError.
    """
    if not isinstance(chain, list) or not 1 <= len(chain) <= CHAIN_MAX:
        _fail()
    certs = [_cert(item) for item in chain]
    for index, cert in enumerate(certs):
        if index == 0:
            # The first hop is the presented leaf: it must not be a CA.
            if cert["ca"]:
                _fail()
        else:
            # Every later hop (intermediate or root) must be a certificate
            # authority ...
            if not cert["ca"]:
                _fail()
            # ... and the previous hop's issuer must equal this hop's subject,
            # otherwise the chain has a missing/broken link.
            if certs[index - 1]["issuer"] != cert["subject"]:
                _fail()
    return [spki_digest(cert) for cert in certs]


def new_ledger():
    """Leaf keys already accepted for one name."""
    return {"used": [], "count": 0}


def _session_id(host, leaf_digest):
    """Stable verdict token for the (hostname, leaf key) session identity.

    Binding the hostname into the token means the same leaf key presented for
    a different hostname is a different session and may succeed once per name.
    """
    return hashlib.sha256(
        b"certpin-session\x00" + host.encode("ascii") + b"\x00" + leaf_digest.encode("ascii")
    ).hexdigest()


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

    # Stage 1 - parse/validate the request envelope.  A failure here returns
    # immediately; no later stage is entered.
    try:
        host = _hostname(hostname)
        if isinstance(now, bool) or not isinstance(now, int) or not 0 <= now <= 10 ** 9:
            _fail()
        if not isinstance(chain, list) or not 1 <= len(chain) <= CHAIN_MAX:
            _fail()
    except (TypeError, ValueError):
        return result

    # Stage 2 - chain ordering, links and CA flags.
    result["stage"] = "chain"
    result["stages"] = list(STAGES[:2])
    try:
        digests = verify_chain(chain)
    except (TypeError, ValueError):
        result["reason"] = "bad_chain"
        return result

    # Stage 3 - compile and strictly validate the pin set.
    result["stage"] = "pin"
    result["stages"] = list(STAGES[:3])
    try:
        compiled = compile_pins(pins)
    except (TypeError, ValueError):
        result["reason"] = "bad_pin"
        return result

    # Stage 4 - policy: validity window, hostname, pinning and revocation.
    result["stage"] = "policy"
    result["stages"] = list(STAGES[:4])
    leaf_cert = chain[0]
    # The pin is compared against the LEAF key (digests[0], presentation
    # order), never against the chain-tail root key.
    leaf_digest = digests[0]

    # Validity window; both endpoints are inclusive ("取等号仍有效").
    if now < leaf_cert["not_before"]:
        result["reason"] = "stale"
        return result
    if now > leaf_cert["not_after"]:
        result["reason"] = "expired"
        return result

    # The requested hostname must match one of the leaf's SAN patterns.
    if not any(hostname_ok(pattern, host) for pattern in leaf_cert["san"]):
        result["reason"] = "hostname"
        return result

    # Revocation hits on the presented leaf reject outright and take priority
    # over any matching non-revoked (passing) pin.
    if any(pin["revoked"] and pin["value"] == leaf_digest for pin in compiled):
        result["reason"] = "revoked_pin"
        return result

    # Whole-string equality against a full canonical digest; no prefix,
    # suffix or case folding.  Revoked entries never count as a pass.
    if not any(pin["value"] == leaf_digest for pin in compiled if not pin["revoked"]):
        result["reason"] = "pin_mismatch"
        return result

    # Stage 5 - verdict: session idempotency and the only ledger mutation.
    # Nothing was written to the ledger above, so every rejection rolls back
    # by construction.
    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    digest = _session_id(host, leaf_digest)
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
