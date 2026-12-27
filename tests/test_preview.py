"""Photo preview: only pictures inside the case are opened, and problems never break the review screen."""
import json
import tempfile
import unittest
from pathlib import Path

from mobile_df.preview import locate, thumbnail


class PreviewTests(unittest.TestCase):
    def test_locate_finds_pictures_in_every_layout_and_never_leaves_the_case(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "secret.jpg").write_bytes(b"x")
            for index, place in enumerate(("working/evidence", "working/extracted", "tools/recovered")):
                case = root / f"case{index}"
                (case / place / "DCIM").mkdir(parents=True)
                (case / place / "DCIM/a.JPG").write_bytes(b"x")
                (case / place / "run.exe").write_bytes(b"x")
                self.assertEqual(locate(case, {"path": "DCIM/a.JPG"}).name, "a.JPG")
                for bad in ("../../../secret.jpg", str(root / "secret.jpg"), "run.exe", "DCIM/missing.jpg", "", None):
                    with self.subTest(place=place, bad=bad):
                        self.assertIsNone(locate(case, {"path": bad}))

    def test_thumbnail_is_small_and_damaged_files_are_explained(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow is not installed")
        with tempfile.TemporaryDirectory() as folder:
            good, bad = Path(folder) / "a.jpg", Path(folder) / "b.jpg"
            Image.new("RGB", (1200, 600), "red").save(good)
            bad.write_bytes(b"\xff\xd8 not a picture")
            self.assertEqual(thumbnail(good, (200, 200)).size, (200, 100))
            with self.assertRaisesRegex(ValueError, "No preview"):
                thumbnail(bad, (200, 200))

    def test_review_screen_shows_the_picture_only_for_picture_findings(self):
        try:
            import tkinter as tk
            from PIL import Image
            root = tk.Tk()
        except Exception as exc:
            self.skipTest(f"Tk or Pillow unavailable: {exc}")
        root.withdraw()
        try:
            from tkinter import ttk
            from mobile_df.desktop import DesktopApp
            with tempfile.TemporaryDirectory() as folder:
                case = Path(folder) / "case"
                (case / "working/evidence").mkdir(parents=True)
                Image.new("RGB", (400, 300), "blue").save(case / "working/evidence/p.png")
                findings = [{"id": str(i), "source": "exiftool", "kind": "metadata", "path": path, "severity": "info",
                             "timestamp": None, "detail": {"File:MIMEType": "image/png"}}
                            for i, path in enumerate(("p.png", "gone.png"))]
                (case / "results.json").write_text(json.dumps({"case_id": "C", "findings": findings}), encoding="utf-8")
                app = DesktopApp(root, data_dir=folder, settings_path=Path(folder) / "settings.json")
                app.show_case_review(case)
                root.update()

                def walk(widget):
                    for child in widget.winfo_children():
                        yield child
                        yield from walk(child)

                table = next(w for w in walk(app.content) if isinstance(w, ttk.Treeview) and "what" in w["columns"])
                picture = next(w for w in walk(app.content) if isinstance(w, tk.Label) and str(w.cget("cursor")) == "hand2"
                               and isinstance(w.master.winfo_children()[-1], tk.Text))
                shown = {}
                for row in table.get_children():
                    table.selection_set(row)
                    root.update()
                    shown[bool(picture.winfo_manager())] = str(picture.cget("image"))
                self.assertEqual(set(shown), {True, False}, "hidden when the file is not in the working copy")
                self.assertTrue(shown[True])
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
