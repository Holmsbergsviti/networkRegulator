"""
activity_window.py -- LanLens activity / consent log viewer.

Opened from the main window's "Activity log" button. It shows the local,
append-only record LanLens keeps of every action you authorized that touches
another device's traffic -- routing, cut-off, print capture, HTTPS inspection
-- with the time and the device it was aimed at. Read-only: it only displays
the log netreg_attest already writes; it never starts or changes anything.

Can be opened two ways:
* In-process (fast path):  activity_window.open_activity(parent_window)
* Standalone:              python activity_window.py
"""
import subprocess
import sys
import tkinter as tk
from tkinter import ttk

import netreg_ui as ui
import netreg_attest as attest


def open_activity(master):
    """Open the activity-log viewer in the current process as a child window."""
    win = ActivityLogUI(master)
    ui.raise_window(win, master)
    return win


class ActivityLogUI(tk.Toplevel):
    def __init__(self, master=None):
        super().__init__(master)
        self.title("LanLens — Activity log")
        self.geometry("720x520")
        self.minsize(560, 400)
        ui.apply_theme(self)

        ui.header(self, "Activity log",
                  "Every action you authorized that touched a device's traffic, "
                  "with when and what it targeted. Read-only.")

        # --- action bar ----------------------------------------------------
        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=16, pady=(12, 6))
        ttk.Button(bar, text="Refresh", style="Accent.TButton",
                   command=self.reload).pack(side="right")
        ttk.Button(bar, text="Reveal log file",
                   command=self._reveal).pack(side="right", padx=8)
        self.status = ui.StatusBar(bar)
        self.status.pack(side="left")

        # --- table ---------------------------------------------------------
        body = ttk.Frame(self)
        body.pack(fill="both", expand=True, padx=16, pady=(0, 8))
        cols = ("When", "Action", "Target", "Authorized")
        self.tree = ttk.Treeview(body, columns=cols, show="headings", height=14)
        vsb = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        for c, w, anchor in (("When", 170, "w"), ("Action", 230, "w"),
                             ("Target", 180, "w"), ("Authorized", 100, "center")):
            self.tree.heading(c, text=c)
            self.tree.column(c, width=w, anchor=anchor)
        ui.style_tree(self.tree)
        ui.enable_copy(self.tree)
        self._empty_iid = None

        ttk.Label(
            self,
            text=("This log is kept on this computer only. The \"I own this "
                  "network / authorized\" box you tick before routing, cutting "
                  "off or inspecting a device is recorded here so there's an "
                  "honest trail of what was authorized and when — it records "
                  "your affirmation, it can't verify ownership."),
            style="Muted.TLabel", wraplength=680, justify="left",
        ).pack(fill="x", padx=16, pady=(0, 12))

        self.reload()

    def reload(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._empty_iid = None
        try:
            entries = attest.read_entries()
        except Exception as e:
            entries = []
            self.status.set(f"Couldn't read the log: {e}", "error")
        if not entries:
            self._empty_iid = self.tree.insert(
                "", "end",
                values=("—", "No authorized actions recorded yet.", "", ""))
            self.status.set("No activity recorded yet.", "idle")
            return
        for i, e in enumerate(entries):
            self.tree.insert(
                "", "end", tags=("even" if i % 2 else "odd",),
                values=(e.get("ts", ""), e.get("label", e.get("action", "")),
                        e.get("target", ""),
                        "yes" if e.get("authorized") else "—"))
        ui.restripe(self.tree)
        self.status.set(f"{len(entries)} recorded action(s). Newest first.", "ok")

    def _reveal(self):
        """Show the log file in the OS file browser."""
        path = attest.log_path()
        try:
            if sys.platform == "darwin":
                subprocess.Popen(["open", "-R", path])
            elif sys.platform.startswith("win"):
                subprocess.Popen(["explorer", "/select,", path])
            else:
                import os
                subprocess.Popen(["xdg-open", os.path.dirname(path) or "."])
        except Exception as e:
            self.status.set(f"Couldn't reveal the log: {e}", "error")


if __name__ == "__main__":
    root = tk.Tk()
    root.withdraw()
    win = ActivityLogUI(root)
    win.protocol("WM_DELETE_WINDOW", root.destroy)
    root.mainloop()
