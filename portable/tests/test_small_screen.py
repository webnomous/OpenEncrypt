"""Run with a virtual 640x400 desktop at 144 dpi. No real files or passwords."""
import os
import unittest
from unittest.mock import patch


@unittest.skipUnless(os.environ.get("DISPLAY"), "requires an X display")
class SmallScreenTests(unittest.TestCase):
    def test_long_folder_leaves_action_and_message_visible(self):
        import tkinter as tk
        from openencrypt_portable.gui import Window

        root = tk.Tk()
        self.addCleanup(root.destroy)
        if (root.winfo_screenwidth(), root.winfo_screenheight()) != (640, 400):
            self.skipTest("run on a 640x400 virtual display")
        root.geometry("+0+0")
        window = Window(root)
        root.update()
        folder = ("/media/test/FILES/Hand-off/December/Invoices/Sample folder for offline review/"
                  "Batch 2026/Unsigned copies/Individual documents/Research sample/Invoices")
        self.assertEqual(len(folder), 150)
        with patch("tkinter.filedialog.askdirectory", return_value=folder), \
             patch("openencrypt_portable.gui.is_container", return_value=False):
            window.folder_button.invoke()
        root.update()
        self.assertEqual(window.selected.get(), folder)
        self.assertEqual(window.action.cget("text"), "Encrypt")
        self.assertFalse(window.action.instate(["disabled"]))
        for widget in (window.password, window.confirm, window.action, window.frame.winfo_children()[-1]):
            with self.subTest(widget=str(widget)):
                self.assertTrue(widget.winfo_ismapped())
                self.assertLessEqual(widget.winfo_rooty() + widget.winfo_height(), 400)
                self.assertLessEqual(widget.winfo_rootx() + widget.winfo_width(), 640)
