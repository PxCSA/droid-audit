import zipfile

import pytest

from droidaudit.apk_loader import InvalidAPKError, load_apk


def test_missing_file(tmp_path):
    with pytest.raises(InvalidAPKError):
        load_apk(tmp_path / "nope.apk")


def test_not_a_zip(tmp_path):
    bad = tmp_path / "fake.apk"
    bad.write_text("this is not an apk")
    with pytest.raises(InvalidAPKError, match="ZIP"):
        load_apk(bad)


def test_zip_without_manifest(tmp_path):
    bad = tmp_path / "empty.apk"
    with zipfile.ZipFile(bad, "w") as z:
        z.writestr("hello.txt", "hi")
    with pytest.raises(InvalidAPKError, match="AndroidManifest"):
        load_apk(bad)