import hashlib
import os
import subprocess
import sys
import tempfile

folder = os.path.dirname(os.path.abspath(__file__))
KEY1 = "0123456789ABCDEF"
KEY2 = "133457799BBCDFF1"


def run(*args):
    command = [sys.executable, os.path.join(folder, "main.py")] + list(args)
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")
    return result.stdout.strip(), result.returncode


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def write_file(path, data):
    with open(path, "wb") as f:
        f.write(data)


def sha256(path):
    return hashlib.sha256(read_file(path)).hexdigest()


tmp = tempfile.mkdtemp()

files = {
    "empty.bin": b"",
    "one_byte.bin": b"A",
    "eight_bytes.bin": b"12345678",
    "seventeen_bytes.bin": b"0123456789ABCDEFG",
    "image.jpg": read_file(os.path.join(folder, "test_image.jpg")),
    "cyrillic.txt": "Доброго дня! Це тестовий файл кирилицею.\n".encode("utf-8"),
}

print("1. Encrypt, decrypt, compare SHA-256")
for name, data in files.items():
    path = os.path.join(tmp, name)
    write_file(path, data)
    run("enc", KEY1, path, path + ".enc")
    run("dec", KEY1, path + ".enc", path + ".dec")

    print()
    print(name, "-", len(data), "bytes, encrypted file", os.path.getsize(path + ".enc"), "bytes")
    print("original ", sha256(path))
    print("decrypted", sha256(path + ".dec"))

print()
print("2. MAC")
path = os.path.join(tmp, "cyrillic.txt")
tag, code = run("mac", KEY1, path)
print("MAC", tag)

out, code = run("verify", KEY1, path, tag)
print("same file, same key:", out, "exit code", code)

write_file(path, files["cyrillic.txt"] + b".")
out, code = run("verify", KEY1, path, tag)
print("one byte added to the file:", out, "exit code", code)

write_file(path, files["cyrillic.txt"])
out, code = run("verify", KEY2, path, tag)
print("another key:", out, "exit code", code)

print()
print("3. Encrypt-then-MAC, key 1 for encryption and key 2 for MAC")
secret = os.path.join(tmp, "secret.txt")
packet = os.path.join(tmp, "secret.enc")
write_file(secret, "Таємне повідомлення для отримувача.".encode("utf-8"))

run("enc", KEY1, secret, packet)
tag, code = run("mac", KEY2, packet)
print("sender: MAC of the ciphertext", tag)

out, code = run("verify", KEY2, packet, tag)
print("recipient, packet not changed: verify", out)
run("dec", KEY1, packet, secret + ".dec")
print("decrypted file SHA-256 equals the original:", sha256(secret) == sha256(secret + ".dec"))

damaged = bytearray(read_file(packet))
damaged[12] = damaged[12] ^ 1
write_file(packet, bytes(damaged))
out, code = run("verify", KEY2, packet, tag)
print("recipient, one bit changed on the way: verify", out, "so the file is not decrypted")

print()
print("4. Key checks")
path = os.path.join(tmp, "cyrillic.txt")

out, code = run("mac", "0101010101010101", path)
print("weak key:", out, "exit code", code)

out, code = run("mac", "01FE01FE01FE01FE", path)
print("semi-weak key:", out, "exit code", code)

out, code = run("mac", "0023456789ABCDEF", path)
print("wrong parity:", out, "exit code", code)
