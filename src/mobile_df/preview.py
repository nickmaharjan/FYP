"""Find the picture behind a finding in the case's working copy and make a small preview of it."""
from pathlib import Path, PurePosixPath

PICTURES = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tif", ".tiff"}
# Where tools saw the evidence: a copied folder, an unpacked archive, or files recovered from a disk image.
ROOTS = ("working/evidence", "working/extracted", "tools/recovered")


def locate(folder, finding):
    """The picture a finding is about, inside the case folder, or None. Never leaves the case folder."""
    path = str(finding.get("path") or "").replace("\\", "/")
    if PurePosixPath(path).suffix.lower() not in PICTURES:
        return None
    for name in ROOTS:
        root = (Path(folder) / name).resolve()
        try:
            candidate = (root / path).resolve()
            if candidate.is_relative_to(root) and candidate.is_file():
                return candidate
        except (OSError, ValueError):
            continue
    return None


def thumbnail(path, size):
    """A Pillow image no larger than size, turned the right way up. Raises ValueError when there is no preview."""
    try:
        from PIL import Image, ImageOps
    except ImportError:
        raise ValueError("Previews need the Pillow package; run scripts/setup.ps1 again") from None
    try:
        with Image.open(path) as image:
            image.draft("RGB", size)            # lets JPEG decode at a reduced size
            image = ImageOps.exif_transpose(image)
            image.thumbnail(size)
            return image.convert("RGB")
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError) as exc:
        raise ValueError(f"No preview: {type(exc).__name__}") from None
