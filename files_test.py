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

print("Шифрування, розшифрування, порівняння SHA-256")
for name, data in files.items():
    path = os.path.join(tmp, name)
    write_file(path, data)
    run("enc", KEY1, path, path + ".enc")
    run("dec", KEY1, path + ".enc", path + ".dec")

    print()
    print(name, "-", len(data), "байтів, зашифрований файл", os.path.getsize(path + ".enc"), "байтів")
    print("оригінал    ", sha256(path))
    print("розшифровано", sha256(path + ".dec"))

print()
print("2. MAC")
path = os.path.join(tmp, "cyrillic.txt")
tag, code = run("mac", KEY1, path)
print("MAC", tag)

out, code = run("verify", KEY1, path, tag)
print("той самий файл, той самий ключ:", out, "код виходу", code)

write_file(path, files["cyrillic.txt"] + b".")
out, code = run("verify", KEY1, path, tag)
print("до файлу додано один байт:", out, "код виходу", code)

write_file(path, files["cyrillic.txt"])
out, code = run("verify", KEY2, path, tag)
print("інший ключ:", out, "код виходу", code)

print()
print("Encrypt-then-MAC, ключ 1 для шифрування і ключ 2 для MAC")
secret = os.path.join(tmp, "secret.txt")
packet = os.path.join(tmp, "secret.enc")
write_file(secret, "Таємне повідомлення для отримувача.".encode("utf-8"))

run("enc", KEY1, secret, packet)
tag, code = run("mac", KEY2, packet)
print("відправник: MAC шифротексту", tag)

out, code = run("verify", KEY2, packet, tag)
print("одержувач, пакет не змінено: verify", out)
run("dec", KEY1, packet, secret + ".dec")
print("SHA-256 оригіналу     ", sha256(secret))
print("SHA-256 розшифрованого", sha256(secret + ".dec"))

damaged = bytearray(read_file(packet))
damaged[12] = damaged[12] ^ 1
write_file(packet, bytes(damaged))
out, code = run("verify", KEY2, packet, tag)
print("одержувач, по дорозі змінено один біт: verify", out, "тому файл не розшифровується")

print()
print("Перевірка ключів")
path = os.path.join(tmp, "cyrillic.txt")

out, code = run("mac", "0101010101010101", path)
print("слабкий ключ:", out, "код виходу", code)

out, code = run("mac", "01FE01FE01FE01FE", path)
print("напівслабкий ключ:", out, "код виходу", code)

out, code = run("mac", "0023456789ABCDEF", path)
print("неправильна парність:", out, "код виходу", code)
