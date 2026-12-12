#!/usr/bin/env python3
"""
Minimal Tkinter GUI for the password manager.
Reuses crypto/storage from password_manager.py (same passwords.dat format).
"""

import json
import os
import queue
import threading
import tkinter as tk
from tkinter import ttk, messagebox
from tkinter import font as tkfont

import password_manager as pm
from cryptography.fernet import Fernet


def _pick_cyrillic_family(root):
    """Return a TrueType family with Cyrillic coverage.

    The default Tk core font on some systems is the X11 bitmap font "fixed",
    which has no Cyrillic glyphs — labels then render as blanks/boxes.
    """
    try:
        fams = set(tkfont.families(root))
    except Exception:
        fams = set()
    for cand in ("DejaVu Sans", "Noto Sans", "Liberation Sans", "Carlito",
                 "Arial", "Helvetica", "Verdana"):
        if cand in fams:
            return cand
    return tkfont.nametofont("TkDefaultFont").cget("family")


def _show_modal(win, parent):
    """Make a Toplevel modal safely.

    grab_set() right after creation raises TclError("window not viewable")
    because the window isn't mapped yet — this aborts dialog construction and
    leaves an empty grey window. Wait until it is viewable first.
    """
    win.transient(parent)
    win.update_idletasks()
    try:
        win.wait_visibility()
    except tk.TclError:
        pass
    try:
        win.grab_set()
    except tk.TclError:
        pass


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Менеджер паролей")
        self.root.geometry("620x480")
        self.root.minsize(520, 400)

        self.key = None
        self.data = {}
        self.frame = None
        self._q = queue.Queue()
        self._pending = False
        self.auth_btn = None

        # Force every Tk font to a real TrueType family with Cyrillic coverage.
        base_family = _pick_cyrillic_family(root)
        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont",
                     "TkCaptionFont", "TkSmallCaptionFont", "TkIconFont", "TkTooltipFont"):
            try:
                tkfont.nametofont(name).configure(family=base_family, size=11)
            except Exception:
                pass
        self.f_title = tkfont.Font(family=base_family, size=20, weight="bold")
        self.f_sub = tkfont.Font(family=base_family, size=12)
        self.f_label = tkfont.Font(family=base_family, size=11, weight="bold")
        self.f_text = tkfont.Font(family=base_family, size=12)
        self.f_btn = tkfont.Font(family=base_family, size=11)
        self._c = dict(bg="#1e2126", panel="#262b33", entry="#2a2f37",
                       fg="#e8ebef", muted="#98a2b3", accent="#7db3ff",
                       sel="#2f6fed", sep="#454c57")
        root.configure(bg=self._c["bg"])


        try:
            style = ttk.Style(self.root)
            style.configure("TFrame", background=self._c["bg"])
            style.configure("TLabel", background=self._c["bg"], foreground=self._c["fg"], font=self.f_sub)
            style.configure("TButton", font=self.f_btn, background=self._c["panel"],
                            foreground=self._c["fg"], borderwidth=1, focusthickness=0, padding=(10, 5))
            style.map("TButton", background=[("active", self._c["entry"])])
            style.configure("TEntry", fieldbackground=self._c["entry"], foreground=self._c["fg"],
                            insertcolor=self._c["fg"], font=self.f_text)
        except Exception:
            pass

        self.build_unlock()

    # ---------- helpers ----------
    def clear(self):
        if self.frame is not None:
            self.frame.destroy()
        self.frame = ttk.Frame(self.root, padding=22)
        self.frame.pack(fill="both", expand=True)
        return self.frame

    def busy(self, msg):
        self.root.config(cursor="watch")
        self.status.config(text=msg, foreground=self._c["fg"], font=self.f_sub)

    def idle(self):
        self.root.config(cursor="")

    def start_worker(self, fn):
        """Run fn() in a thread; it must return ('ok', payload) or ('error', msg)."""
        if self._pending:  # ignore overlapping submissions (e.g. double-click)
            return
        self._pending = True
        self._set_auth_enabled(False)
        self._poll()

        def work():
            try:
                self._q.put(fn())
            except SystemExit:
                self._q.put(("error", "Недостаточно памяти для KDF"))
            except Exception as e:
                self._q.put(("error", str(e)))

        threading.Thread(target=work, daemon=True).start()

    def _set_auth_enabled(self, enabled):
        b = getattr(self, "auth_btn", None)
        if b is not None:
            try:
                b.configure(state="normal" if enabled else "disabled")
            except Exception:
                pass

    def _poll(self):
        """Poll worker queue from the MAIN thread only."""
        items = []
        while True:
            try:
                items.append(self._q.get_nowait())
            except queue.Empty:
                break
        if not items:
            if self._pending:
                self.root.after(50, self._poll)
            return
        kind, payload = items[-1]  # most recent result; drop any stale ones
        self._pending = False
        self._set_auth_enabled(True)
        if kind == "ok":
            try:
                self.enter_main(payload)
            except Exception as e:
                self.key = None
                self.fail(f"Ошибка открытия хранилища: {e}")
        else:
            self.fail(payload)

    def load_all(self):
        salt, token, n, r, p = pm.load_file()
        data = json.loads(Fernet(self.key).decrypt(token).decode())
        self._salt, self._params = salt, (n, r, p)
        return data

    def persist(self):
        salt, (n, r, p) = self._salt, self._params
        pm.save_data(self.key, self.data, salt, n, r, p)

    def _try_persist(self, snapshot) -> bool:
        """Persist self.data; on failure roll back to snapshot and report."""
        try:
            self.persist()
            return True
        except Exception as e:
            self.data = snapshot
            self.refresh_list()
            messagebox.showerror("Ошибка сохранения",
                                 f"Не удалось записать файл хранилища:\n{e}")
            return False

    # ---------- unlock / create ----------
    def build_unlock(self):
        f = self.clear()
        creating = not pm.DATA_FILE.exists()

        ttk.Label(f, text="🔐  Менеджер паролей", font=self.f_title,
                  foreground=self._c["accent"]).pack(pady=(4, 2))

        if creating:
            subtitle = "Первичная настройка — создайте мастер-пароль"
            hint = f"Минимальная длина — {pm.MIN_PASSWORD_LEN} символов"
            button_text = "Создать хранилище"
        else:
            subtitle = "Введите мастер-пароль для входа в хранилище"
            hint = ""
            button_text = "Войти"

        ttk.Label(f, text=subtitle, font=self.f_sub, foreground=self._c["muted"]).pack(pady=(0, 16))

        ttk.Label(f, text="МАСТЕР-ПАРОЛЬ", font=self.f_label).pack(anchor="w")
        self.p1 = ttk.Entry(f, show="*", width=46, font=self.f_text)
        self.p1.pack(pady=(4, 10), fill="x")

        self.p2 = None
        if creating:
            ttk.Label(f, text="ПОВТОРИТЕ МАСТЕР-ПАРОЛЬ", font=self.f_label).pack(anchor="w")
            self.p2 = ttk.Entry(f, show="*", width=46, font=self.f_text)
            self.p2.pack(pady=(4, 10), fill="x")

        if hint:
            ttk.Label(f, text=hint, font=self.f_sub, foreground=self._c["muted"]).pack(anchor="w", pady=(0, 6))

        self.status = ttk.Label(f, text="", font=self.f_sub)
        self.status.pack(pady=8)

        self.auth_btn = ttk.Button(f, text=button_text,
                                   command=self.do_create if creating else self.do_unlock)
        self.auth_btn.pack(pady=6, fill="x", ipady=6)

        self.p1.focus_set()
        self.p1.bind("<Return>", lambda e: (self.do_create if creating else self.do_unlock)())

    def do_create(self):
        p1 = self.p1.get()
        p2 = self.p2.get()
        if p1 != p2:
            self.status.config(text="Пароли не совпадают", foreground="red")
            return
        if len(p1) < pm.MIN_PASSWORD_LEN:
            self.status.config(text=f"Минимум {pm.MIN_PASSWORD_LEN} символов", foreground="red")
            return

        self.busy("Создание хранилища… (несколько секунд)")

        def work():
            salt = os.urandom(pm.SALT_SIZE)
            key = pm.derive_key(p1, salt, pm.SCRYPT_N, pm.SCRYPT_R, pm.SCRYPT_P)
            pm.save_data(key, {}, salt, pm.SCRYPT_N, pm.SCRYPT_R, pm.SCRYPT_P)
            return ("ok", key)

        self.start_worker(work)

    def do_unlock(self):
        pwd = self.p1.get()
        self.busy("Проверка пароля… (несколько секунд)")

        def work():
            try:
                salt, token, n, r, p = pm.load_file()
                key = pm.derive_key(pwd, salt, n, r, p)
                json.loads(Fernet(key).decrypt(token).decode())
                return ("ok", key)
            except Exception:
                return ("error", "Неверный пароль или повреждённый файл")

        self.start_worker(work)

    def fail(self, msg):
        self.idle()
        self.status.config(text=msg, foreground="red")

    # ---------- main screen ----------
    def enter_main(self, key):
        self.key = key
        self.idle()
        self.data = self.load_all()

        f = self.clear()
        ttk.Label(f, text="🔐  Мои пароли", font=self.f_title,
                  foreground=self._c["accent"]).pack(anchor="w")
        ttk.Label(f, text="Двойной клик по записи — открыть. Выберите строку и нажмите кнопку.",
                  font=self.f_sub, foreground=self._c["muted"]).pack(anchor="w", pady=(0, 10))

        header = ttk.Frame(f)
        header.pack(fill="x", pady=(0, 2))
        body = ttk.Frame(f)
        body.pack(fill="both", expand=True)

        self._lbs = []
        for i, title in enumerate(["Название", "Логин", "Заметки"]):
            expand = (i == 2)
            if i > 0:
                tk.Frame(header, width=2, bg=self._c["bg"]).pack(side="left", fill="y")
                tk.Frame(body, width=2, bg=self._c["sep"]).pack(side="left", fill="y")
            tk.Label(header, text=title.upper(), bg=self._c["bg"], fg=self._c["muted"],
                     font=self.f_label, anchor="w").pack(side="left", fill="x", expand=expand)
            lb = tk.Listbox(body, font=self.f_text, bg=self._c["entry"], fg=self._c["fg"],
                            selectbackground=self._c["sel"], selectforeground="white",
                            highlightthickness=0, activestyle="none", exportselection=False)
            lb.pack(side="left", fill="both", expand=expand)
            lb.bind("<Double-Button-1>", lambda e: self.do_show())
            lb.bind("<<ListboxSelect>>", self._sync_sel)
            lb.bind("<ButtonRelease-1>", self._sync_sel)
            lb.bind("<MouseWheel>", self._wheel)
            lb.bind("<Button-4>", self._wheel)
            lb.bind("<Button-5>", self._wheel)
            self._lbs.append(lb)

        sb = ttk.Scrollbar(body, orient="vertical")
        sb.pack(side="right", fill="y")

        def _scroll(*a):
            for lb in self._lbs:
                lb.yview(*a)
            sb.set(*self._lbs[0].yview())

        sb.configure(command=_scroll)
        for lb in self._lbs:
            lb.configure(yscrollcommand=lambda *a: sb.set(*self._lbs[0].yview()))

        tk.Frame(header, width=sb.winfo_reqwidth() or 16, bg=self._c["bg"]).pack(side="right")

        self.refresh_list()

        btns = ttk.Frame(f)
        btns.pack(fill="x", pady=(12, 0))
        ttk.Button(btns, text="Добавить запись", command=self.do_add).pack(side="left", ipady=4)
        ttk.Button(btns, text="Показать", command=self.do_show).pack(side="left", padx=6, ipady=4)
        ttk.Button(btns, text="Удалить", command=self.do_delete).pack(side="left", ipady=4)
        ttk.Button(btns, text="Заблокировать", command=self.do_lock).pack(side="right", ipady=4)

    def refresh_list(self):
        for lb in self._lbs:
            lb.delete(0, tk.END)
        self._names = list(self.data.keys())
        if not self._names:
            self._lbs[0].insert(tk.END, "(пока нет ни одной записи — нажмите «Добавить запись»)")
            return
        for name in self._names:
            ent = self.data[name]
            self._lbs[0].insert(tk.END, name)
            self._lbs[1].insert(tk.END, ent.get("username", ""))
            self._lbs[2].insert(tk.END, ent.get("notes", ""))

    def _sync_sel(self, event=None):
        if event is None or getattr(self, "_syncing", False):
            return
        src = event.widget
        sel = src.curselection()
        self._syncing = True
        try:
            for lb in self._lbs:
                if lb is src:
                    continue
                lb.selection_clear(0, tk.END)
                if sel:
                    lb.selection_set(sel[0])
                    lb.activate(sel[0])
        finally:
            self._syncing = False

    def _wheel(self, event):
        num = getattr(event, "num", 0)
        if num == 4:
            n = -1
        elif num == 5:
            n = 1
        else:
            n = -1 if event.delta > 0 else 1
        for lb in self._lbs:
            lb.yview_scroll(n, "units")
        return "break"

    def selected_name(self):

        idx = None
        for lb in self._lbs:
            sel = lb.curselection()
            if sel:
                idx = sel[0]
                break
        if idx is None or not self._names:
            messagebox.showinfo("Пароли", "Сначала выберите запись в списке.")
            return None
        return self._names[idx]

    def do_add(self):
        AddDialog(self.root, self._on_added, self.f_text, self.f_label)

    def _on_added(self, name, username, password, notes):
        if name in self.data and not messagebox.askyesno(
                "Перезаписать?", f"Запись «{name}» уже существует. Перезаписать её?"):
            return False
        snap = dict(self.data)
        self.data[name] = {"username": username, "password": password, "notes": notes}
        if self._try_persist(snap):
            self.refresh_list()
            return True
        return False

    def do_show(self):
        name = self.selected_name()
        if not name:
            return
        EditDialog(self.root, name, self.data[name], self.f_text, self.f_label,
                   on_save=self._on_edited)

    def _on_edited(self, old_name, new_name, username, password, notes):
        if new_name != old_name and new_name in self.data and not messagebox.askyesno(
                "Перезаписать?", f"Запись «{new_name}» уже существует. Перезаписать её?"):
            return False
        snap = dict(self.data)
        if new_name != old_name:
            self.data.pop(old_name, None)
        self.data[new_name] = {"username": username, "password": password, "notes": notes}
        if self._try_persist(snap):
            self.refresh_list()
            return True
        return False

    def do_delete(self):
        name = self.selected_name()
        if not name:
            return
        if messagebox.askyesno("Удалить", f"Удалить запись «{name}»?"):
            snap = dict(self.data)
            del self.data[name]
            if self._try_persist(snap):
                self.refresh_list()

    def do_lock(self):
        self.key = None
        self.data = {}
        self.build_unlock()


class AddDialog:
    def __init__(self, parent, on_save, f_text, f_label):
        self.on_save = on_save
        self.win = tk.Toplevel(parent)
        self.win.title("Добавить запись")
        self.win.geometry("440x440")

        f = ttk.Frame(self.win, padding=18)
        f.pack(fill="both", expand=True)

        ttk.Label(f, text="Новая запись", font=f_label).pack(anchor="w", pady=(0, 8))

        self.entries = {}
        fields = [("НАЗВАНИЕ (сайт / приложение)", "name", ""),
                  ("ЛОГИН / EMAIL", "username", ""),
                  ("ПАРОЛЬ", "password", "*"),
                  ("ЗАМЕТКИ (необязательно)", "notes", "")]
        for label, key, show in fields:
            ttk.Label(f, text=label, font=f_label).pack(anchor="w", pady=(8, 0))
            e = ttk.Entry(f, show=show, width=44, font=f_text)
            e.pack(fill="x", pady=(2, 0))
            self.entries[key] = e
            if key == "name":
                self.first = e

        row = ttk.Frame(f)
        row.pack(fill="x", pady=(16, 0))
        ttk.Button(row, text="Сохранить", command=self.save).pack(side="right")
        ttk.Button(row, text="Отмена", command=self.win.destroy).pack(side="right", padx=(0, 8))
        self.first.focus_set()
        _show_modal(self.win, parent)

    def save(self):
        name = self.entries["name"].get().strip()
        if not name:
            messagebox.showerror("Ошибка", "Название не может быть пустым.", parent=self.win)
            return
        if self.on_save(name, self.entries["username"].get().strip(),
                        self.entries["password"].get(), self.entries["notes"].get().strip()):
            self.win.destroy()


class EditDialog:
    def __init__(self, parent, name, entry, f_text, f_label, on_save):
        self.on_save = on_save
        self.old_name = name
        self.win = tk.Toplevel(parent)
        self.win.title("Запись")
        self.win.geometry("460x460")

        f = ttk.Frame(self.win, padding=18)
        f.pack(fill="both", expand=True)

        ttk.Label(f, text="РЕДАКТИРОВАНИЕ ЗАПИСИ", font=f_label).pack(anchor="w", pady=(0, 8))

        self.entries = {}
        fields = [("НАЗВАНИЕ (сайт / приложение)", "name", entry.get("name", name), ""),
                  ("ЛОГИН / EMAIL", "username", entry.get("username", ""), ""),
                  ("ПАРОЛЬ", "password", entry.get("password", ""), "*"),
                  ("ЗАМЕТКИ", "notes", entry.get("notes", ""), "")]
        self.first = None
        for label, key, value, show in fields:
            ttk.Label(f, text=label, font=f_label).pack(anchor="w", pady=(8, 0))
            row = ttk.Frame(f)
            row.pack(fill="x", pady=(2, 0))
            e = ttk.Entry(row, show=show, font=f_text)
            e.insert(0, value)
            e.pack(side="left", fill="x", expand=True)
            self.entries[key] = e
            if key == "name":
                self.first = e
            if key == "password":
                ttk.Button(row, text="Копировать",
                           command=self._copy_pwd).pack(side="left", padx=(8, 0))

        row = ttk.Frame(f)
        row.pack(fill="x", pady=(16, 0))
        ttk.Button(row, text="Сохранить", command=self.save).pack(side="right")
        ttk.Button(row, text="Отмена", command=self.win.destroy).pack(side="right", padx=(0, 8))
        if self.first is not None:
            self.first.focus_set()
        _show_modal(self.win, parent)

    def _copy_pwd(self):
        self.win.clipboard_clear()
        self.win.clipboard_append(self.entries["password"].get())
        messagebox.showinfo("Скопировано", "Пароль скопирован в буфер обмена.", parent=self.win)

    def save(self):
        new_name = self.entries["name"].get().strip()
        if not new_name:
            messagebox.showerror("Ошибка", "Название не может быть пустым.", parent=self.win)
            return
        if self.on_save(self.old_name, new_name,
                        self.entries["username"].get().strip(),
                        self.entries["password"].get(),
                        self.entries["notes"].get().strip()):
            self.win.destroy()


def main():
    root = tk.Tk()
    try:
        ttk.Style().theme_use("clam")
    except Exception:
        pass
    for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont"):
        try:
            tkfont.nametofont(name).configure(size=11)
        except Exception:
            pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
