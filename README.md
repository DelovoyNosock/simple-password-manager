# Password Manager

GUI-менеджер паролей. Хранилище — зашифрованный `passwords.dat` рядом с местом запуска.

## Готовая версия

Linux:

```bash
tar -xzf PasswordManager-linux-x86_64.tar.gz
cd PasswordManager
./PasswordManager
```

Windows/macOS: скачать архив своей системы из Releases, распаковать и запустить приложение.

## Сборка

```bash
pip install cryptography pyinstaller
pyinstaller --onedir --name PasswordManager --collect-all tkinter password_manager_gui.py
```

## Файлы

- `password_manager.py` — логика и шифрование
- `password_manager_gui.py` — интерфейс
