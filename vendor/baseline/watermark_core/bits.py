"""Strict bit/byte utilities. Token-ID width is unrelated to carrier rate."""
from __future__ import annotations


def check_bits(bits: str, *, length: int | None = None) -> str:
    if not isinstance(bits, str) or any(c not in "01" for c in bits):
        raise ValueError("expected a string containing only 0 and 1")
    if length is not None and len(bits) != length:
        raise ValueError(f"expected {length} bits, got {len(bits)}")
    return bits


def bytes_to_bits(data: bytes) -> str:
    return "".join(f"{b:08b}" for b in data)


def bits_to_bytes(bits: str) -> bytes:
    check_bits(bits)
    if len(bits) % 8:
        raise ValueError("byte encoding needs a multiple of 8 bits")
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def xor_bits(a: str, b: str) -> str:
    check_bits(a)
    check_bits(b, length=len(a))
    return "".join(str(int(x != y)) for x, y in zip(a, b))


def hamming(a: str, b: str) -> int:
    return xor_bits(a, b).count("1")


def token_ids_to_bits(token_ids: list[int], *, token_width: int, vocab_size: int) -> str:
    if type(token_width) is not int or token_width < (vocab_size - 1).bit_length():
        raise ValueError("token_width must cover the entire model vocabulary")
    if any(type(t) is not int or not 0 <= t < vocab_size for t in token_ids):
        raise ValueError("token ID outside the model vocabulary")
    return "".join(f"{t:0{token_width}b}" for t in token_ids)


def bits_to_token_ids(bits: str, *, token_width: int, vocab_size: int) -> list[int]:
    check_bits(bits)
    if token_width < (vocab_size - 1).bit_length() or len(bits) % token_width:
        raise ValueError("invalid token width or incomplete token representation")
    ids = [int(bits[i:i + token_width], 2) for i in range(0, len(bits), token_width)]
    if any(t >= vocab_size for t in ids):
        raise ValueError("recovered content contains an invalid token ID")
    return ids

