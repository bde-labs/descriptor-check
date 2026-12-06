"""Decode Base58Check without interpreting key material."""
import hashlib

ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

def decode(value: str) -> tuple[bytes | None, str]:
    number = 0
    for char in value:
        if char not in ALPHABET:
            return None, 'invalid base58 character'
        number = number * 58 + ALPHABET.index(char)
    data = b'\0' * (len(value) - len(value.lstrip('1')))
    data += number.to_bytes((number.bit_length() + 7) // 8, 'big')
    if len(data) < 5:
        return None, 'base58check data too short'
    payload, checksum = data[:-4], data[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        return None, 'invalid base58check checksum'
    return payload, ''
