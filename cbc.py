import hmac

from des import make_subkeys, des_block, xor_bits


def bytes_to_bits(data):
    bits = ""

    for byte in data:
        bits += format(byte, "08b")

    return bits


def bits_to_bytes(bits):
    data = bytearray()

    for i in range(0, len(bits), 8):
        data.append(int(bits[i:i + 8], 2))

    return bytes(data)


def pad(data):
    count = 8 - len(data) % 8
    return data + bytes([count]) * count


def unpad(data):
    count = data[-1]
    if count < 1 or count > 8:
        raise ValueError("неправильне доповнення")

    if data[-count:] != bytes([count]) * count:
        raise ValueError("неправильне доповнення")

    return data[:-count]


def cbc_encrypt(data, key_bits, iv):
    subkeys = make_subkeys(key_bits)
    padded = pad(data)

    previous = bytes_to_bits(iv)
    result = iv

    for i in range(0, len(padded), 8):
        block = bytes_to_bits(padded[i:i + 8])
        mixed = xor_bits(block, previous)
        encrypted = des_block(mixed, subkeys)
        result += bits_to_bytes(encrypted)
        previous = encrypted

    return result


def cbc_decrypt(data, key_bits):
    subkeys = make_subkeys(key_bits)
    reversed_subkeys = subkeys[::-1]

    if len(data) < 16 or len(data) % 8 != 0:
        raise ValueError("неправильна довжина шифротексту")

    iv = data[:8]
    ciphertext = data[8:]

    previous = bytes_to_bits(iv)
    result = b""

    for i in range(0, len(ciphertext), 8):
        block = bytes_to_bits(ciphertext[i:i + 8])
        decrypted = des_block(block, reversed_subkeys)
        plain = xor_bits(decrypted, previous)
        result += bits_to_bytes(plain)
        previous = block

    return unpad(result)


def cbc_mac(data, key_bits):
    zero_iv = bytes(8)
    encrypted = cbc_encrypt(data, key_bits, zero_iv)
    return encrypted[-8:]


def verify_mac(data, key_bits, tag):
    computed = cbc_mac(data, key_bits)
    return hmac.compare_digest(computed, tag) # prevent timing attack
