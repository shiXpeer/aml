"""TRON base58check canonicalization. The same rules the notifier prototype used."""

from __future__ import annotations

import hashlib

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58check_encode(raw: bytes) -> str:
    digest = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    payload = raw + digest[:4]
    number = int.from_bytes(payload, "big")
    characters: list[str] = []
    while number:
        number, remainder = divmod(number, 58)
        characters.append(ALPHABET[remainder])
    zeros = 0
    for byte in payload:
        if byte == 0:
            zeros += 1
        else:
            break
    return ("1" * zeros) + "".join(reversed(characters))


def base58check_decode(value: str) -> bytes | None:
    if not value or any(character not in ALPHABET for character in value):
        return None
    number = 0
    for character in value:
        number = number * 58 + ALPHABET.index(character)
    zeros = 0
    for character in value:
        if character == "1":
            zeros += 1
        else:
            break
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    payload = (b"\x00" * zeros) + body
    if len(payload) < 5:
        return None
    data, checksum = payload[:-4], payload[-4:]
    digest = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
    if checksum != digest:
        return None
    return data


def normalize_tron(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith("41") and len(text) == 42:
        try:
            raw = bytes.fromhex(text)
        except ValueError:
            return None
    else:
        raw = base58check_decode(text)
        if raw is None:
            return None
    if len(raw) != 21 or raw[0] != 0x41:
        return None
    return base58check_encode(raw)


def tron_evm_hex(value: str) -> str | None:
    """20-byte 0x form of a TRON address."""
    canonical = normalize_tron(value)
    if not canonical:
        return None
    raw = base58check_decode(canonical)
    if raw is None or len(raw) != 21:
        return None
    return "0x" + raw[1:].hex()


def tron_from_evm(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith("0x") or text.startswith("0X"):
        text = text[2:]
    if len(text) == 64:
        text = text[-40:]
    if len(text) != 40:
        return None
    return normalize_tron("41" + text.lower())


def normalize_evm(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith("0x") or text.startswith("0X"):
        text = text[2:]
    if len(text) != 40:
        return None
    try:
        bytes.fromhex(text)
    except ValueError:
        return None
    return "0x" + text.lower()


def normalize_bitcoin(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith(("bc1", "tb1")) and 14 <= len(text) <= 90 and text.isalnum():
        return text
    if text[:1] in {"1", "3"} and 26 <= len(text) <= 35 and all(character in ALPHABET for character in text):
        return text
    return None


def normalize_solana(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not 32 <= len(text) <= 44 or any(character not in ALPHABET for character in text):
        return None
    return text


def normalize_address(network_id: str, value: str) -> str | None:
    if network_id in {"tronMainnet", "tronNile"}:
        return normalize_tron(value)
    if network_id in {"ethereum", "polygon"}:
        return normalize_evm(value)
    if network_id == "bitcoin":
        return normalize_bitcoin(value)
    if network_id == "solana":
        return normalize_solana(value)
    return None


def same_address(left: str, right: str) -> bool:
    canonical = normalize_tron(left)
    return bool(canonical) and canonical == normalize_tron(right)
