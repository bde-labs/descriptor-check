"""Descriptor checksum from BIP 380 (BSD-2-Clause)."""
INPUT_CHARSET = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
CHECKSUM_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
GENERATOR = (0xF5DEE51989, 0xA9FDCA3312, 0x1BAB10E32D, 0x3706B1677A, 0x644D626FFD)

def descsum_polymod(symbols: list[int]) -> int:
    chk = 1
    for value in symbols:
        top = chk >> 35
        chk = ((chk & 0x7ffffffff) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= GENERATOR[i]
    return chk

def descsum_expand(s: str) -> list[int] | None:
    groups = []
    result = []
    for char in s:
        value = INPUT_CHARSET.find(char)
        if value == -1:
            return None
        result.append(value & 31)
        groups.append(value >> 5)
        if len(groups) == 3:
            result.append(groups[0] * 9 + groups[1] * 3 + groups[2])
            groups = []
    if len(groups) == 1:
        result.append(groups[0])
    elif len(groups) == 2:
        result.append(groups[0] * 3 + groups[1])
    return result

def descsum_create(s: str) -> str | None:
    expanded = descsum_expand(s)
    if expanded is None:
        return None
    value = descsum_polymod(expanded + [0] * 8) ^ 1
    return s + '#' + ''.join(CHECKSUM_CHARSET[(value >> (5 * (7-i))) & 31] for i in range(8))

def descsum_check(s: str) -> bool:
    if len(s) < 9 or s.count('#') != 1 or s[-9] != '#':
        return False
    expanded = descsum_expand(s[:-9])
    if expanded is None or any(c not in CHECKSUM_CHARSET for c in s[-8:]):
        return False
    return descsum_polymod(expanded + [CHECKSUM_CHARSET.index(c) for c in s[-8:]]) == 1
