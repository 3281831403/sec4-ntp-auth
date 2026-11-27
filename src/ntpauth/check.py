"""Authenticated time synchronization packet handling."""

from __future__ import annotations

import hashlib
import hmac
import struct
from datetime import datetime, timezone
from typing import Iterable, Mapping

PACKET_SIZE = 64
SIGNED_SIZE = 48
AUTH_SIZE = 16
MAGIC = b"NTP4"
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
TIMESTAMP_OFFSET = 12
TIMESTAMP_SIZE = 24


def parse_packet(raw: bytes) -> dict:
    """Parse a fixed-size wire packet into its fields.

    The wire layout is a four-byte magic value, version and mode bytes, two
    flag bytes, a four-byte key identifier, a twenty-four byte UTC timestamp,
    a four-byte sequence number, an eight-byte nonce, and a sixteen-byte
    authentication field.
    """
    raw = bytes(raw)
    if len(raw) != PACKET_SIZE:
        raise ValueError("packet must be 64 bytes")

    encoded = raw[TIMESTAMP_OFFSET : TIMESTAMP_OFFSET + TIMESTAMP_SIZE]
    text = encoded.split(b"\x00", 1)[0].decode("ascii")
    stamp = datetime.strptime(text, TIMESTAMP_FORMAT).replace(tzinfo=timezone.utc)
    timestamp = stamp.timestamp()

    return {
        "raw": raw,
        "signed": raw[:SIGNED_SIZE],
        "magic": raw[:4],
        "version": raw[4],
        "mode": raw[5],
        "flags": raw[6:8],
        "key_id": struct.unpack(">I", raw[8:12])[0],
        "timestamp": timestamp,
        "timestamp_text": text,
        "sequence": struct.unpack(">I", raw[36:40])[0],
        "nonce": raw[40:48],
        "auth": raw[48:64],
    }


def check_key_id(key_id: int, trusted: Iterable[int]) -> bool:
    """Return whether a key identifier may be used for authentication.

    The identifier must be a positive integer and must belong to the
    caller-supplied set of trusted key identifiers.
    """
    if not isinstance(key_id, int) or isinstance(key_id, bool):
        return False
    if key_id <= 0:
        return False
    return key_id in set(trusted)


def verify_auth(packet: dict, key: bytes) -> bool:
    """Verify the authentication field of a parsed packet.

    The authentication field is an HMAC-SHA256 truncation over the entire
    signed portion of the packet (every byte preceding the authentication
    field), so any tampering with any field invalidates the packet. The
    computed value is compared against the wire value in constant time.
    """
    auth = packet.get("auth")
    if not isinstance(auth, (bytes, bytearray)) or len(auth) != AUTH_SIZE:
        return False

    signed = packet.get("signed")
    if not isinstance(signed, (bytes, bytearray)) or len(signed) != SIGNED_SIZE:
        return False

    raw = packet.get("raw")
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != PACKET_SIZE:
        return False

    # The signed portion and the raw prefix must describe the same bytes.
    if bytes(signed) != bytes(raw)[:SIGNED_SIZE]:
        return False

    if not isinstance(key, (bytes, bytearray)) or len(key) == 0:
        return False

    expected = hmac.new(bytes(key), bytes(signed), hashlib.sha256).digest()[:AUTH_SIZE]
    return hmac.compare_digest(expected, bytes(auth))


def check_replay(state: dict, timestamp: float) -> bool:
    """Return whether a timestamp is fresh for the supplied state.

    A timestamp is rejected when it has already been accepted (recorded in
    ``seen``) or when it is no newer than the most recently accepted
    timestamp, which prevents an old packet from winding the clock back.
    """
    if not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool):
        return False

    seen = state.get("seen", ())
    if timestamp in seen:
        return False

    last_timestamp = state.get("last_timestamp")
    if isinstance(last_timestamp, (int, float)) and not isinstance(
        last_timestamp, bool
    ):
        if timestamp <= last_timestamp:
            return False

    return True


def check_offset(offset: float, policy: dict) -> bool:
    """Return whether an offset is acceptable under the supplied policy.

    The policy must supply a non-negative ``max_abs`` bound; the absolute
    value of the offset must not exceed it. A missing or malformed policy is
    treated as a failure rather than silently permissive.
    """
    if not isinstance(policy, Mapping):
        return False
    max_abs = policy.get("max_abs")
    if not isinstance(max_abs, (int, float)) or isinstance(max_abs, bool):
        return False
    if max_abs < 0:
        return False
    if not isinstance(offset, (int, float)) or isinstance(offset, bool):
        return False
    return abs(float(offset)) <= float(max_abs)


def apply_time(state: dict, offset: float, now: float) -> dict:
    """Return a state with the accepted offset applied."""
    updated = dict(state)
    updated["offset"] = float(offset)
    updated["last_applied"] = now
    return updated


def validate_packet(packet: dict) -> list[str]:
    """Return the structural problems found in a parsed packet."""
    issues: list[str] = []
    key_id = packet.get("key_id")
    if key_id is None or key_id == 0:
        issues.append("zero_key_id")
    if packet.get("timestamp") is None:
        issues.append("missing_timestamp")
    return issues


def packet_batch(packets: list[dict], key: Mapping[int, bytes], state: dict) -> dict:
    """Validate a batch of parsed packets and return per-packet outcomes.

    The key argument maps each trusted key identifier to its shared secret.
    The result contains accepted timestamps, rejected timestamps, per-packet
    result records, and the state produced by the batch.

    Each packet is evaluated independently: a failure on one packet leaves
    the state untouched and never affects the evaluation of the others. The
    clock is adjusted only after the packet has passed structural, key
    identifier, authentication, replay, and offset checks, so no
    unauthenticated or replayed packet can ever modify the time, and no
    packet can be accepted twice.
    """
    current = dict(state)
    current["seen"] = set(state.get("seen", ()))
    accepted: list[float] = []
    rejected: list[float] = []
    results: list[dict] = []
    trusted = set(key)

    for index, packet in enumerate(packets):
        timestamp = packet.get("timestamp")
        offset = packet.get("offset", 0.0)

        # 1. Structural validation.
        issues = validate_packet(packet)
        if issues:
            rejected.append(timestamp)
            results.append({"index": index, "accepted": False, "issues": issues})
            continue

        # 2. The key identifier must identify a trusted key.
        key_id = packet.get("key_id", 0)
        if not check_key_id(key_id, trusted):
            rejected.append(timestamp)
            results.append(
                {"index": index, "accepted": False, "issues": ["untrusted_key_id"]}
            )
            continue

        # 3. The authentication field must cover the entire packet and
        #    verify under the trusted secret. No state changes happen until
        #    this succeeds.
        secret = key.get(key_id, b"")
        if not verify_auth(packet, secret):
            rejected.append(timestamp)
            results.append(
                {"index": index, "accepted": False, "issues": ["auth_failed"]}
            )
            continue

        # 4. Replay protection: a timestamp seen before, or one that would
        #    move the clock backwards relative to the last accepted packet,
        #    is rejected.
        if not check_replay(current, timestamp):
            rejected.append(timestamp)
            results.append(
                {"index": index, "accepted": False, "issues": ["replayed_timestamp"]}
            )
            continue

        # 5. The proposed offset must be within the configured policy.
        if not check_offset(offset, current.get("policy", {})):
            rejected.append(timestamp)
            results.append(
                {"index": index, "accepted": False, "issues": ["offset_out_of_policy"]}
            )
            continue

        # All checks passed: only now may the packet adjust the time.
        current = apply_time(current, offset, timestamp)
        current["last_timestamp"] = timestamp
        current["seen"].add(timestamp)
        accepted.append(timestamp)
        results.append({"index": index, "accepted": True, "issues": []})

    return {
        "accepted": accepted,
        "rejected": rejected,
        "results": results,
        "state": current,
    }