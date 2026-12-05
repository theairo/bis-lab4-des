from des import make_subkeys, des_block, bits_to_hex
from cbc import bytes_to_bits, cbc_encrypt, cbc_mac

message = b"Now is the time for all "
key_bits = bytes_to_bits(bytes.fromhex("0123456789ABCDEF"))

# vector 1
subkeys = make_subkeys(bytes_to_bits(bytes.fromhex("133457799BBCDFF1")))
block = bytes_to_bits(bytes.fromhex("0123456789ABCDEF"))
result = des_block(block, subkeys)
print("\nVector 1\nexpected 85E813540F0AB405")
print("got", bits_to_hex(result))

# vector 2
subkeys = make_subkeys(key_bits)
block = bytes_to_bits(b"Now is t")
result = des_block(block, subkeys)
print("\nVector 2\nexpected 3FA40E8A984D4815")
print("got", bits_to_hex(result))

# vector 3, CBC with the IV from the assignment
iv = bytes.fromhex("1234567890ABCDEF")
result = cbc_encrypt(message, key_bits, iv)
print("\nVector 3\nexpected E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6")
print("got", result[8:32].hex().upper())

# vector 4
tag = cbc_mac(message, key_bits)
print("\nVector 4\nexpected 11B27D834A55577B")
print("got", tag.hex().upper())

# vector 5
tag = cbc_mac(b"", key_bits)
print("\nVector 5\nexpected 086F9A1D74C94D4E")
print("got", tag.hex().upper())
