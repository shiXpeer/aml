"""Strict network identities for evidence; never infer network from arbitrary identifiers."""

from dataclasses import dataclass
from Crypto.Hash import keccak
from app.addresses import normalize_tron, base58check_decode, ALPHABET


@dataclass(frozen=True)
class Identity:
    network: str
    canonical: str
    display: str


def _decode58(value):
    n = 0
    for char in value:
        if char not in ALPHABET:
            raise ValueError("invalid_base58")
        n = n * 58 + ALPHABET.index(char)
    return b"\0" * (len(value) - len(value.lstrip("1"))) + (
        n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    )


def _bitcoin(value, network):
    if len(value) > 90:
        raise ValueError("invalid_bitcoin")
    if value.lower().startswith(("bc1", "tb1", "bcrt1")):
        if value != value.lower() and value != value.upper():
            raise ValueError("mixed_case_bitcoin")
        text = value.lower()
        pos = text.rfind("1")
        hrp = text[:pos]
        if hrp != ("bc" if network == "bitcoin" else "tb"):
            raise ValueError("bitcoin_network_mismatch")
        alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        try:
            vals = [alphabet.index(c) for c in text[pos + 1 :]]
        except ValueError:
            raise ValueError("invalid_bech32") from None
        if len(vals) < 7 or vals[0] > 16:
            raise ValueError("invalid_witness_version")
        check = 1
        expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + vals
        for v in expanded:
            top = check >> 25
            check = ((check & 0x1FFFFFF) << 5) ^ v
            for i, g in enumerate(
                [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
            ):
                if top >> i & 1:
                    check ^= g
        if check != (1 if vals[0] == 0 else 0x2BC830A3):
            raise ValueError("invalid_bech32_checksum")
        acc = bits = 0
        program = []
        for v in vals[1:-6]:
            acc = (acc << 5) | v
            bits += 5
            while bits >= 8:
                bits -= 8
                program.append((acc >> bits) & 255)
        if bits >= 5 or ((acc << (8 - bits)) & 255):
            raise ValueError("invalid_witness_padding")
        if not 2 <= len(program) <= 40 or (
            vals[0] == 0 and len(program) not in (20, 32)
        ):
            raise ValueError("invalid_witness_program")
        return text
    raw = base58check_decode(value)
    versions = (0, 5) if network == "bitcoin" else (111, 196)
    if raw is None or len(raw) != 21 or raw[0] not in versions:
        raise ValueError("invalid_bitcoin_network_or_checksum")
    return value


def normalize(network, value):
    if not isinstance(value, str) or not value or len(value) > 128:
        raise ValueError("invalid_address")
    value = value.strip()
    if network == "tronMainnet":
        addr = normalize_tron(value)
        if not addr:
            raise ValueError("invalid_tron_checksum")
        return Identity(network, addr, addr)
    if network in ("evm", "ethereum", "polygon"):
        raw = value[2:] if value.startswith(("0x", "0X")) else value
        if len(raw) != 40:
            raise ValueError("invalid_evm_length")
        try:
            if len(bytes.fromhex(raw)) != 20:
                raise ValueError("invalid_evm_hex")
        except ValueError:
            raise ValueError("invalid_evm_hex") from None
        lower = raw.lower()
        h = keccak.new(digest_bits=256, data=lower.encode()).hexdigest()
        checksum = "".join(
            c.upper() if c in "abcdef" and int(h[i], 16) >= 8 else c
            for i, c in enumerate(lower)
        )
        return Identity(network, "0x" + lower, "0x" + checksum)
    if network in ("bitcoin", "bitcoinTestnet"):
        canonical = _bitcoin(value, network)
        return Identity(network, canonical, canonical)
    if network == "solana":
        if len(_decode58(value)) != 32:
            raise ValueError("invalid_solana_length")
        return Identity(network, value, value)
    raise ValueError("unsupported_network")
