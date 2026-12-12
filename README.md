# Password Manager (переносимая сборка)

Консольный/GUI менеджер паролей на Python. Шифрование — **Fernet** (AES-128-CBC + HMAC),
ключ из мастер-пароля — **scrypt**. Все пароли лежат в одном зашифрованном файле
`passwords.dat` рядом с местом запуска.

В этой папке — готовая к распространению сборка под **Linux x86_64**:
`PasswordManager-linux-x86_64.tar.gz` (26 МБ). Внутри бинарник PyInstaller
с собственным Python, библиотеками `cryptography` и Tcl/Tk — отдельная
установка Python не нужна.

## Запуск (Linux x86_64)

```bash
tar -xzf PasswordManager-linux-x86_64.tar.gz
cd PasswordManager
./PasswordManager
```

При первом запуске приложение попросит создать мастер-пароль (минимум 12 символов)
и создаст файл `passwords.dat` в текущей папке. Этот файл и есть ваше хранилище —
переносите его вместе с программой или делайте резервные копии.

> Бинарник собран под Linux x86_64 (glibc). На Windows/macOS его нужно
> пересобрать на той же ОС (см. ниже) — Python-код при этом не меняется.

## Сборка из исходников

Нужен Python 3.11+ и рабочий Tkinter с настоящими шрифтами (DejaVu и т.п.),
а не урезанный `fixed`. На Arch: `sudo pacman -S tk python` (или ваш аналог).

```bash
python3 -m venv venv
./venv/bin/pip install cryptography pyinstaller

# Linux: если Tk берётся не из системных библиотек, укажите их явно,
# например для распакoванного пакета tk в ~/.local/tkroot:
export LD_LIBRARY_PATH=$HOME/.local/tkroot/usr/lib
export TCL_LIBRARY=$HOME/.local/tkroot/usr/lib/tcl8.6
export TK_LIBRARY=$HOME/.local/tkroot/usr/lib/tk8.6

./venv/bin/python -m PyInstaller --onedir --noconfirm --name PasswordManager \
  --collect-all tkinter \
  --add-binary "$HOME/.local/tkroot/usr/lib/libtk8.6.so:." \
  --add-binary "$HOME/.local/tkroot/usr/lib/libtcl8.6.so:." \
  password_manager_gui.py
# результат: dist/PasswordManager/
```

На Windows/macOS та же команда PyInstaller сработает без `--add-binary`
(PyInstaller подхватит Tcl/Tk сам).

## Файлы

- `password_manager.py` — ядро: крипта, формат файла, CLI.
- `password_manager_gui.py` — графический интерфейс (Tkinter), точка входа сборки.
- `dist/PasswordManager/` — готовое приложение (не хранить в git, см. `.gitignore`).
- `PasswordManager-linux-x86_64.tar.gz` — архив для распространения (в Releases).

## Публикация на GitHub

См. раздел «GitHub» в корневом README репозитория или выполните:

```bash
cd packaged
printf 'build/\ndist/\n__pycache__/\npasswords.dat\n*.tar.gz\n*.bak\nvenv*/\n' > .gitignore
git init
git add .gitignore README.md password_manager.py password_manager_gui.py requirements.txt
git commit -m "Password Manager: source + portable build"
# создайте репозиторий на github.com, затем:
git remote add origin git@github.com:<ВАШ_ЛОГИН>/<РЕПО>.git
git branch -M main
git push -u origin main
```

Готовый `PasswordManager-linux-x86_64.tar.gz` прикрепите в **Releases**
(кнопка «Draft a new release» → прикрепить файл), а не коммитьте в репозиторий —
бинарник тяжёлый (26 МБ), git он замедлит.
