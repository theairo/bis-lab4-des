from des_tables import IP, FP, PC1, PC2, SHIFTS, E, P, SBOXES


def permute(bits, table):
    result = ""

    for position in table:
        result += bits[position - 1]

    return result


def rotate_left(bits, count):
    return bits[count:] + bits[:count]


def make_subkeys(key_bits):
    key56 = permute(key_bits, PC1)
    c = key56[:28]
    d = key56[28:]

    subkeys = []
    for shift in SHIFTS:
        c = rotate_left(c, shift)
        d = rotate_left(d, shift)
        subkey = permute(c + d, PC2)
        subkeys.append(subkey)

    return subkeys


def xor_bits(a, b):
    result = ""

    for i in range(len(a)):
        if a[i] == b[i]:
            result += "0"
        else:
            result += "1"

    return result


def sbox_lookup(six_bits, sbox):
    row = int(six_bits[0] + six_bits[5], 2)
    column = int(six_bits[1:5], 2)
    value = sbox[row][column]
    return format(value, "04b")


def f(right, subkey):
    expanded = permute(right, E)
    mixed = xor_bits(expanded, subkey)

    output = ""
    for i in range(8):
        chunk = mixed[i * 6:(i + 1) * 6]
        output += sbox_lookup(chunk, SBOXES[i])

    return permute(output, P)


def bits_to_hex(bits):
    width = len(bits) // 4
    return format(int(bits, 2), "0" + str(width) + "X")


def group_bits(bits, size):
    groups = []
    for i in range(0, len(bits), size):
        groups.append(bits[i:i + size])
    return " ".join(groups)


def des_block(block_bits, subkeys, trace=False):
    bits = permute(block_bits, IP)
    left = bits[:32]
    right = bits[32:]

    if trace:
        print("After IP: L0 =", bits_to_hex(left), "R0 =", bits_to_hex(right))

    for i in range(16):
        new_left = right
        new_right = xor_bits(left, f(right, subkeys[i]))
        left = new_left
        right = new_right

        if trace:
            print("Round", i + 1)
            print("K" + str(i + 1), "=", group_bits(subkeys[i], 6))
            print("L" + str(i + 1), "=", bits_to_hex(left), "R" + str(i + 1), "=", bits_to_hex(right))

    combined = right + left
    result = permute(combined, FP)

    if trace:
        print("R16L16 =", bits_to_hex(combined))
        print("After FP =", bits_to_hex(result))

    return result
