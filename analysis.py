import time

from des import make_subkeys, des_block, bits_to_hex
from cbc import bytes_to_bits, cbc_encrypt, cbc_decrypt


def encrypt(key_hex, block_hex):
    subkeys = make_subkeys(bytes_to_bits(bytes.fromhex(key_hex)))
    block_bits = bytes_to_bits(bytes.fromhex(block_hex))
    return bits_to_hex(des_block(block_bits, subkeys))


def invert(hex_text):
    number = int(hex_text, 16)
    flipped = number ^ 0xFFFFFFFFFFFFFFFF
    return format(flipped, "016X")


BLOCK = "0123456789ABCDEF"

print("Властивості ключа")

# parity bits do not matter, key_b is key_a with the last bit of every byte flipped
key_a = "133457799BBCDFF1"
key_b = "123556789ABDDEF0"
print("два ключі, що відрізняються лише бітами парності")
print("key_a", key_a, "дає", encrypt(key_a, BLOCK))
print("key_b", key_b, "дає", encrypt(key_b, BLOCK))

# weak key, encrypting twice gives the plaintext back
weak = "0101010101010101"
once = encrypt(weak, BLOCK)
twice = encrypt(weak, once)
print("слабкий ключ", weak)
print("відкритий текст", BLOCK, "після 1 шифрування", once, "після 2 шифрувань", twice)
once = encrypt(key_a, BLOCK)
twice = encrypt(key_a, once)
print("звичайний ключ", key_a)
print("відкритий текст", BLOCK, "після 1 шифрування", once, "після 2 шифрувань", twice)

# complement property, E(not K, not P) = not E(K, P)
left = encrypt(invert(key_a), invert(BLOCK))
right = invert(encrypt(key_a, BLOCK))
print("властивість доповнення")
print("E(¬K, ¬P)", left)
print("¬E(K, P) ", right)

# time of a full search of 2^56 keys on this computer
count = 1000
start = time.perf_counter()
for i in range(count):
    encrypt(key_a, BLOCK)
seconds_per_key = (time.perf_counter() - start) / count
seconds_total = seconds_per_key * 2 ** 56
years = seconds_total / (60 * 60 * 24 * 365)
print("повний перебір 2^56 ключів")
print("один ключ (розклад ключа і один блок) займає", seconds_per_key, "секунд")
print("2^56 ключів займають", round(years), "років на одному ядрі, у середньому вдвічі менше")

print()
print("Поширення помилки в CBC")

key_bits = bytes_to_bits(bytes.fromhex("0123456789ABCDEF"))
message = b"AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDDEEEEEEEE"
iv = bytes.fromhex("1234567890ABCDEF")
encrypted = cbc_encrypt(message, key_bits, iv)

# bytes 0 to 7 are the IV, ciphertext block 2 starts at byte 16
damaged = bytearray(encrypted)
damaged[16] = damaged[16] ^ 1

decrypted = cbc_decrypt(bytes(damaged), key_bits)
for i in range(0, 40, 8):
    print("блок", i // 8 + 1, decrypted[i:i + 8])
