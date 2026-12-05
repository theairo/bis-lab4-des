from cbc import bytes_to_bits

WEAK_KEYS = [
    "0101010101010101",
    "FEFEFEFEFEFEFEFE",
    "E0E0E0E0F1F1F1F1",
    "1F1F1F1F0E0E0E0E",
]

SEMI_WEAK_KEYS = [
    "01FE01FE01FE01FE", "FE01FE01FE01FE01",
    "1FE01FE00EF10EF1", "E01FE01FF10EF10E",
    "01E001E001F101F1", "E001E001F101F101",
    "1FFE1FFE0EFE0EFE", "FE1FFE1FFE0EFE0E",
    "011F011F010E010E", "1F011F010E010E01",
    "E0FEE0FEF1FEF1FE", "FEE0FEE0FEF1FEF1",
]


def bad_parity_bytes(key_bytes):
    bad = []

    for i in range(len(key_bytes)):
        ones = format(key_bytes[i], "08b").count("1")
        if ones % 2 == 0:
            bad.append(i + 1)

    return bad


def parse_key(key_hex):
    key_hex = key_hex.strip().upper()

    key_bytes = bytes.fromhex(key_hex)

    bad = bad_parity_bytes(key_bytes)
    if len(bad) > 0:
        raise ValueError("порушено непарну парність у байтах з номерами " + str(bad))

    if key_hex in WEAK_KEYS:
        raise ValueError("слабкий ключ DES")

    if key_hex in SEMI_WEAK_KEYS:
        raise ValueError("напівслабкий ключ DES")

    return bytes_to_bits(key_bytes)
