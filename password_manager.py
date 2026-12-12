#!/usr/bin/env python3
"""
Simple console password manager using Fernet encryption.

File format (passwords.dat):
    MAGIC   4 bytes  b'PMv1'
    version 1 byte   (= 1)
    N       4 bytes  big-endian uint32  (scrypt cost)
    r       4 bytes  big-endian uint32
    p       4 bytes  big-endian uint32
    salt    16 bytes
    token   rest     (Fernet token: AES-128-CBC + HMAC)

KDF parameters are stored IN the file, so changing the defaults never makes
existing vaults unreadable — each vault is decrypted with the params it was
created with (versioned format).

Threat model:
  - Protects data at rest against offline attack on the file
    (scrypt KDF + authenticated encryption).
  - Does NOT protect against: keyloggers, malware with memory access,
    screen capture, or physical access to an unlocked terminal.
  - Passwords live in memory as immutable Python str (cannot be reliably
    wiped); the master key lives for the session. Acceptable tradeoff for a
    local console tool.
"""

import json
import os
import sys
import struct
import getpass
import base64
import tempfile
import stat
from pathlib import Path
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

DATA_FILE = Path("passwords.dat")

MAGIC = b"PMv1"
VERSION = 1
SALT_SIZE = 16
HEADER_FMT = ">4sBIII"  # magic, version, N, r, p
HEADER_SIZE = struct.calcsize(HEADER_FMT)  # 17
MIN_PASSWORD_LEN = 12

# Default scrypt params (N=2^18 ≈ 256 MiB, ~1-2s — balance for interactive use)
SCRYPT_N = 2**18
SCRYPT_R = 8
SCRYPT_P = 1


def derive_key(master_password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    """Derive Fernet key from master password using scrypt."""
    try:
        kdf = Scrypt(salt=salt, length=32, n=n, r=r, p=p)
        key = kdf.derive(master_password.encode())
    except (MemoryError, OSError) as e:
        print(f"Ошибка: недостаточно памяти для KDF (N=2^{n.bit_length()-1}). {e}")
        sys.exit(1)
    return base64.urlsafe_b64encode(key)


def atomic_write(path: Path, data: bytes):
    """Atomically write data to file with 0o600 permissions."""
    fd, tmp_path = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)  # 0o600
    except Exception:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass
        raise


def save_data(key: bytes, data: dict, salt: bytes, n: int, r: int, p: int):
    """Encrypt and atomically save: header || salt || token."""
    f = Fernet(key)
    token = f.encrypt(json.dumps(data, ensure_ascii=False).encode())
    header = struct.pack(HEADER_FMT, MAGIC, VERSION, n, r, p)
    atomic_write(DATA_FILE, header + salt + token)


def load_file() -> tuple[bytes, bytes, int, int, int]:
    """Load file, return (salt, token, n, r, p) parsed from header."""
    raw = DATA_FILE.read_bytes()
    if len(raw) < HEADER_SIZE + SALT_SIZE:
        raise ValueError("Файл слишком короткий или повреждён")
    magic, version, n, r, p = struct.unpack(HEADER_FMT, raw[:HEADER_SIZE])
    if magic != MAGIC:
        raise ValueError("Неверная сигнатура файла")
    if version != VERSION:
        raise ValueError(f"Неподдерживаемая версия формата: {version}")
    salt = raw[HEADER_SIZE:HEADER_SIZE + SALT_SIZE]
    token = raw[HEADER_SIZE + SALT_SIZE:]
    return salt, token, n, r, p


def setup_master_password():
    """Initial setup: create master password."""
    print("=== Первоначальная настройка ===")
    while True:
        pwd1 = getpass.getpass("Введите мастер-пароль: ")
        pwd2 = getpass.getpass("Подтвердите мастер-пароль: ")
        if pwd1 != pwd2:
            print("Пароли не совпадают. Попробуйте снова.")
            continue
        if len(pwd1) < MIN_PASSWORD_LEN:
            print(f"Мастер-пароль должен быть не короче {MIN_PASSWORD_LEN} символов.")
            continue
        break

    salt = os.urandom(SALT_SIZE)
    key = derive_key(pwd1, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    save_data(key, {}, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)

    print("Мастер-пароль установлен. Хранилище создано.")
    return key


def unlock_vault() -> bytes:
    """Unlock existing vault with master password."""
    if not DATA_FILE.exists():
        return setup_master_password()

    salt, token, n, r, p = load_file()
    attempts = 3

    while attempts > 0:
        pwd = getpass.getpass("Введите мастер-пароль: ")
        print("Проверка пароля (может занять несколько секунд)...", flush=True)
        key = derive_key(pwd, salt, n, r, p)

        try:
            f = Fernet(key)
            f.decrypt(token)  # Verify
            print("Доступ разрешен.")
            return key
        except Exception:
            pass

        attempts -= 1
        print(f"Неверный пароль. Осталось попыток: {attempts}")

    print("Превышено количество попыток.")
    sys.exit(1)


def load_data(key: bytes) -> dict:
    """Load and decrypt password data."""
    salt, token, n, r, p = load_file()
    f = Fernet(key)
    decrypted = f.decrypt(token)
    return json.loads(decrypted.decode())


def add_password(key: bytes):
    data = load_data(key)
    name = input("Название (сайт/приложение): ").strip()
    if not name:
        print("Название не может быть пустым.")
        return
    if name in data:
        if input(f"'{name}' уже существует. Перезаписать? (y/N): ").lower() != 'y':
            return

    username = input("Логин/email: ").strip()
    password = getpass.getpass("Пароль: ")
    notes = input("Заметки (необязательно): ").strip()

    data[name] = {"username": username, "password": password, "notes": notes}
    salt, _, n, r, p = load_file()
    save_data(key, data, salt, n, r, p)
    print(f"Пароль для '{name}' сохранен.")


def list_passwords(key: bytes):
    data = load_data(key)
    if not data:
        print("Хранилище пусто.")
        return
    print("\n=== Сохраненные пароли ===")
    for name, entry in data.items():
        print(f"  {name}: {entry['username']}")


def show_password(key: bytes):
    data = load_data(key)
    name = input("Название записи: ").strip()
    if name not in data:
        print("Запись не найдена.")
        return
    entry = data[name]
    print(f"\nНазвание: {name}")
    print(f"Логин: {entry['username']}")
    print(f"Пароль: {entry['password']}")
    if entry.get('notes'):
        print(f"Заметки: {entry['notes']}")


def delete_password(key: bytes):
    data = load_data(key)
    name = input("Название записи для удаления: ").strip()
    if name not in data:
        print("Запись не найдена.")
        return
    if input(f"Удалить '{name}'? (y/N): ").lower() == 'y':
        del data[name]
        salt, _, n, r, p = load_file()
        save_data(key, data, salt, n, r, p)
        print("Удалено.")


def change_master_password():
    """Change master password - single atomic write, upgrades KDF params."""
    if not DATA_FILE.exists():
        print("Хранилище не найдено.")
        return

    salt, token, n, r, p = load_file()
    old_pwd = getpass.getpass("Текущий мастер-пароль: ")
    print("Проверка пароля (может занять несколько секунд)...", flush=True)
    old_key = derive_key(old_pwd, salt, n, r, p)

    try:
        f = Fernet(old_key)
        data = json.loads(f.decrypt(token).decode())
    except Exception:
        print("Неверный пароль или повреждённый файл.")
        return

    # Get new password
    while True:
        new_pwd1 = getpass.getpass("Новый мастер-пароль: ")
        new_pwd2 = getpass.getpass("Подтвердите новый пароль: ")
        if new_pwd1 != new_pwd2:
            print("Пароли не совпадают. Попробуйте снова.")
            continue
        if len(new_pwd1) < MIN_PASSWORD_LEN:
            print(f"Мастер-пароль должен быть не короче {MIN_PASSWORD_LEN} символов.")
            continue
        break

    # New salt + current default params + re-encrypt in ONE atomic write
    new_salt = os.urandom(SALT_SIZE)
    new_key = derive_key(new_pwd1, new_salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    save_data(new_key, data, new_salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)

    del old_key, data  # reduce memory window
    print("Мастер-пароль изменен. Все данные перезашифрованы.")


def main():
    print("=== Password Manager ===")
    key = unlock_vault()

    while True:
        print("\n--- Меню ---")
        print("1. Добавить пароль")
        print("2. Список паролей")
        print("3. Показать пароль")
        print("4. Удалить пароль")
        print("5. Сменить мастер-пароль")
        print("0. Выход")

        choice = input("Выбор: ").strip()
        if choice == '1':
            add_password(key)
        elif choice == '2':
            list_passwords(key)
        elif choice == '3':
            show_password(key)
        elif choice == '4':
            delete_password(key)
        elif choice == '5':
            change_master_password()
            key = unlock_vault()
        elif choice == '0':
            print("Выход.")
            break
        else:
            print("Неверный выбор.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nПрервано.")
    except Exception as e:
        print(f"Ошибка: {e}")
        sys.exit(1)