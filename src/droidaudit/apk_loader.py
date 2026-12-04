"""Load an APK and expose basic metadata."""
from __future__ import annotations

import hashlib
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from androguard.core.apk import APK


class InvalidAPKError(Exception):
    """Raised when the file is not a valid Android APK."""


@dataclass
class ApkInfo:
    path: str
    package: str
    version_name: str | None
    version_code: str | None
    min_sdk: str | None
    target_sdk: str | None
    app_name: str | None
    permissions: list[str] = field(default_factory=list)
    sha256: str = ""


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_apk(path):
    """Validate and parse an APK. Returns (androguard APK object, ApkInfo)."""
    p = Path(path)
    if not p.is_file():
        raise InvalidAPKError(f"File not found: {p}")
    if not zipfile.is_zipfile(p):
        raise InvalidAPKError("Not a valid APK: file is not a ZIP archive.")

    with zipfile.ZipFile(p) as z:
        names = set(z.namelist())
    if "AndroidManifest.xml" not in names:
        raise InvalidAPKError("Not a valid APK: AndroidManifest.xml is missing.")

    try:
        apk = APK(str(p))
    except Exception as exc:
        raise InvalidAPKError(f"Could not parse APK: {exc}") from exc

    info = ApkInfo(
        path=str(p),
        package=apk.get_package() or "unknown",
        version_name=apk.get_androidversion_name(),
        version_code=apk.get_androidversion_code(),
        min_sdk=apk.get_min_sdk_version(),
        target_sdk=apk.get_target_sdk_version(),
        app_name=apk.get_app_name(),
        permissions=sorted(apk.get_permissions()),
        sha256=_sha256(p),
    )
    return apk, info