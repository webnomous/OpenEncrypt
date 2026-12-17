"""Local desktop front end. Only an explicit button press starts work."""
from pathlib import Path
from queue import Empty, Queue
import threading
import tkinter as tk
from tkinter import filedialog, ttk

from .fileops import decrypt_path, encrypt_path, is_container


class Window:
    def __init__(self, root):
        self.root = root
        self.source = None
        self.decrypting = False
        self.busy = False
        self.results = Queue()
        root.title("OpenEncrypt")
        # A wrapped path must not push the primary action off a short desktop.
        compact = root.winfo_screenheight() <= 540
        root.minsize(480, 320 if compact else 370)
        self.frame = ttk.Frame(root, padding=10 if compact else 24)
        self.frame.grid(sticky="nsew")
        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)
        self.frame.columnconfigure(0, weight=1)

        if not compact:
            ttk.Label(self.frame, text="OpenEncrypt", font=("TkDefaultFont", 20, "bold")).grid(sticky="w")
            ttk.Label(self.frame, text="Choose a file or folder. Your original stays in place.").grid(sticky="w", pady=(2, 14))
        buttons = ttk.Frame(self.frame)
        buttons.grid(sticky="w")
        self.file_button = ttk.Button(buttons, text="Choose file", command=lambda: self.select(False))
        self.folder_button = ttk.Button(buttons, text="Choose folder", command=lambda: self.select(True))
        self.file_button.pack(side="left", padx=(0, 8))
        self.folder_button.pack(side="left")
        self.selected = tk.StringVar(value="No item selected")
        if compact:
            # Keep the full path keyboard-accessible, with the filename in view.
            path = ttk.Entry(self.frame, textvariable=self.selected, state="readonly",
                             width=1, exportselection=False)
            path.grid(sticky="ew", pady=(6, 6))
            self.selected.trace_add("write", lambda *_: root.after_idle(path.xview_moveto, 1))
        else:
            ttk.Label(self.frame, textvariable=self.selected, wraplength=450).grid(sticky="w", pady=(8, 14))
        ttk.Label(self.frame, text="Password").grid(sticky="w")
        self.password = ttk.Entry(self.frame, show="•", width=40)
        self.password.grid(sticky="ew", pady=(2, 6))
        self.confirm_label = ttk.Label(self.frame, text="Confirm new password")
        self.confirm_label.grid(sticky="w")
        self.confirm = ttk.Entry(self.frame, show="•")
        self.confirm.grid(sticky="ew", pady=(2, 8))
        self.action = ttk.Button(self.frame, text="Encrypt", command=self.start, state="disabled")
        self.action.grid(sticky="w")
        self.status = tk.StringVar(value="Choose at least 12 characters for a new password. There is no reset.")
        ttk.Label(self.frame, textvariable=self.status, wraplength=450).grid(sticky="w", pady=(8, 0))
        root.protocol("WM_DELETE_WINDOW", self.close)

    def select(self, folder):
        choice = filedialog.askdirectory(parent=self.root) if folder else filedialog.askopenfilename(parent=self.root)
        if not choice:
            return
        source = Path(choice)
        try:
            decrypting = is_container(source)
        except (OSError, ValueError) as error:
            self.status.set(str(error))
            return
        self.source, self.decrypting = source, decrypting
        self.password.delete(0, tk.END)
        self.confirm.delete(0, tk.END)
        self.selected.set(str(source))
        self.action.configure(text="Decrypt" if decrypting else "Encrypt", state="normal")
        if decrypting:
            self.confirm_label.grid_remove()
            self.confirm.grid_remove()
            self.status.set("Enter the password for this encrypted file.")
        else:
            self.confirm_label.grid()
            self.confirm.grid()
            self.status.set("Choose at least 12 characters. Keep the password somewhere safe.")
        self.password.focus_set()

    def start(self):
        if self.busy or self.source is None:
            return
        password = self.password.get()
        if not self.decrypting and (len(password) < 12 or password != self.confirm.get()):
            self.status.set("Enter at least 12 characters and make sure the two passwords match.")
            return
        if not password:
            self.status.set("Enter the password.")
            return
        self.busy = True
        self.password.delete(0, tk.END)
        self.confirm.delete(0, tk.END)
        for widget in (self.file_button, self.folder_button, self.action, self.password, self.confirm):
            widget.state(["disabled"])
        self.status.set("Working. Keep OpenEncrypt open until the result appears.")
        operation = decrypt_path if self.decrypting else encrypt_path
        threading.Thread(target=self.process, args=(operation, self.source, password)).start()
        self.root.after(100, self.poll)

    def process(self, operation, source, password):
        try:
            self.results.put("Saved to " + str(operation(source, password)))
        except Exception as error:
            self.results.put("Could not finish. " + (str(error) or "Check available memory and disk space."))

    def poll(self):
        try:
            message = self.results.get_nowait()
        except Empty:
            self.root.after(100, self.poll)
            return
        self.busy = False
        self.status.set(message)
        for widget in (self.file_button, self.folder_button, self.action, self.password, self.confirm):
            widget.state(["!disabled"])

    def close(self):
        if self.busy:
            self.status.set("An operation is running. Close OpenEncrypt after it finishes.")
        else:
            self.root.destroy()


def run():
    root = tk.Tk()
    Window(root)
    root.mainloop()
