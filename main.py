import getpass
import os
import sys

from des import make_subkeys, des_block, bits_to_hex
from keys import parse_key
from cbc import bytes_to_bits, cbc_encrypt, cbc_decrypt, cbc_mac, verify_mac

def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def write_file(path, data):
    with open(path, "wb") as f:
        f.write(data)


def hex_to_bytes(text, size):
    try:
        data = bytes.fromhex(text)
    except ValueError:
        raise ValueError("очікується hex-рядок")

    if len(data) != size:
        raise ValueError("очікується " + str(size * 2) + " hex-символів")

    return data


def run_enc(key_bits, in_path, out_path):
    data = read_file(in_path)
    result = cbc_encrypt(data, key_bits, os.urandom(8))
    write_file(out_path, result)
    print("Файл зашифровано:", out_path)
    return 0


def run_dec(key_bits, in_path, out_path):
    data = read_file(in_path)
    result = cbc_decrypt(data, key_bits)
    write_file(out_path, result)
    print("Файл розшифровано:", out_path)
    return 0


def run_mac(key_bits, in_path):
    tag = cbc_mac(read_file(in_path), key_bits)
    print(tag.hex().upper())
    return 0


def run_verify(key_bits, in_path, tag_hex):
    tag = hex_to_bytes(tag_hex, 8)

    if verify_mac(read_file(in_path), key_bits, tag):
        print("OK")
        return 0

    print("FAIL")
    return 1


def run_block(key_bits, block_hex, trace):
    block_bytes = hex_to_bytes(block_hex, 8)
    subkeys = make_subkeys(key_bits)
    block_bits = bytes_to_bits(block_bytes)

    result = des_block(block_bits, subkeys, trace)

    if not trace:
        print(bits_to_hex(result))
    return 0


def interactive():
    mode = input("Режим (enc, dec, mac, verify): ").strip()
    key_hex = getpass.getpass("Ключ (16 hex-символів, не показується): ")
    key_bits = parse_key(key_hex)
    in_path = input("Вхідний файл: ").strip()

    if mode == "enc":
        out_path = input("Вихідний файл: ").strip()
        return run_enc(key_bits, in_path, out_path)

    if mode == "dec":
        out_path = input("Вихідний файл: ").strip()
        return run_dec(key_bits, in_path, out_path)

    if mode == "mac":
        return run_mac(key_bits, in_path)

    if mode == "verify":
        tag_hex = input("MAC (16 hex-символів): ").strip()
        return run_verify(key_bits, in_path, tag_hex)

    raise ValueError("невідомий режим: " + mode)


def main():
    args = sys.argv[1:]

    if len(args) == 0:
        print("Режим не вказано. Команди описані в README.md")
        return 2

    mode = args[0]

    try:
        if mode == "interactive" and len(args) == 1:
            return interactive()

        if mode == "enc" and len(args) == 4:
            return run_enc(parse_key(args[1]), args[2], args[3])

        if mode == "dec" and len(args) == 4:
            return run_dec(parse_key(args[1]), args[2], args[3])

        if mode == "mac" and len(args) == 3:
            return run_mac(parse_key(args[1]), args[2])

        if mode == "verify" and len(args) == 4:
            return run_verify(parse_key(args[1]), args[2], args[3])

        if mode in ("block", "trace") and len(args) == 3:
            return run_block(parse_key(args[1]), args[2], mode == "trace")

        print("Неправильна команда або кількість аргументів. Команди описані в README.md")
        return 2

    except ValueError as error:
        print("Помилка:", error)
        return 2
    except FileNotFoundError as error:
        print("Помилка: файл не знайдено:", error.filename)
        return 2


if __name__ == "__main__":
    sys.exit(main())
