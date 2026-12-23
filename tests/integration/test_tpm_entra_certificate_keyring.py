"""Integration tests for scripts/tpm_entra_certificate.py's software provider, on the real keyring.

These open the Secret Service keyring of the person running them (GNOME Keyring or KWallet).
One writes a certificate entry with a subject made for the test, and the fixture deletes every
entry with that subject afterwards. They run only when the keyring is reachable and already
unlocked, so they never show an unlock prompt. Elsewhere, CI included, they skip. The locked
keyring, its prompt, and the plain-text check's file reading are covered with a fake keyring
in tests/test_tpm_entra_certificate.py.
"""

from __future__ import annotations

import base64
import contextlib
import importlib
import json
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cryptography.hazmat.primitives.serialization import pkcs12

SCRIPTS = Path(__file__).resolve().parent.parent.parent / "scripts"
_ENCRYPTED_KEYRING_HEADER = b"GnomeKeyring\n\r\0\n"


def _unlocked_keyring() -> str | None:
    """Say why the real keyring cannot be used without a prompt, or None when it can.

    Returns:
        The reason to skip, or None.
    """
    if not sys.platform.startswith("linux"):
        return "the script runs on Linux only"
    try:
        import secretstorage
    except ImportError:
        return "secretstorage is not installed"
    try:
        with contextlib.closing(secretstorage.dbus_init()) as connection:
            if secretstorage.get_default_collection(connection).is_locked():
                return "the keyring is locked, and these tests never prompt"
    except secretstorage.SecretStorageException as exc:
        return f"no Secret Service keyring: {exc}"
    return None


_SKIP_REASON = _unlocked_keyring()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(_SKIP_REASON is not None, reason=_SKIP_REASON or ""),
]


@contextlib.contextmanager
def _default_collection() -> Iterator[Any]:
    """Yield the real default collection, resolved from its alias."""
    import secretstorage

    with contextlib.closing(secretstorage.dbus_init()) as connection:
        yield secretstorage.get_collection_by_alias(connection, "default")


@pytest.fixture
def subject() -> Iterator[str]:
    """A subject no real certificate has; its keyring entries are deleted after the test."""
    name = f"azure-auth-test-{uuid.uuid4().hex}"
    yield name
    with _default_collection() as collection:
        for item in list(collection.search_items({"entra-certificate-subject": name})):
            item.delete()


@pytest.fixture
def helper(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[ModuleType]:
    """The script as a module, on the real keyring, with its TPM folder in the test's folder.

    The keyring files are still looked for in the real GNOME Keyring folder, found before
    XDG_DATA_HOME is moved.
    """
    monkeypatch.syspath_prepend(str(SCRIPTS))
    monkeypatch.delitem(sys.modules, "tpm_entra_certificate", raising=False)
    module = importlib.import_module("tpm_entra_certificate")
    real_keyrings = module._gnome_keyrings_folder()
    monkeypatch.setattr(module, "_gnome_keyrings_folder", lambda: real_keyrings)
    monkeypatch.setattr(module, "_stdin_is_terminal", lambda: False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    yield module
    sys.modules.pop("tpm_entra_certificate", None)


def _keyring_file(helper: ModuleType) -> Path | None:
    """Return the real default keyring's GNOME Keyring file, or None when it has none."""
    with _default_collection() as collection:
        name = helper._gnome_keyring_name(collection.collection_path)
    if name is None:
        return None
    file: Path = helper._gnome_keyrings_folder() / f"{name}.keyring"
    return file if file.is_file() else None


def test_a_software_certificate_is_kept_in_the_real_keyring_and_removed(
    helper: ModuleType, subject: str, capsys: pytest.CaptureFixture[str]
) -> None:
    file = _keyring_file(helper)
    if file is not None and not file.read_bytes().startswith(_ENCRYPTED_KEYRING_HEADER):
        pytest.skip(f"the default keyring is kept in plain text ({file}), so it is refused")

    arguments = ["new", "--subject", subject, "--provider", "software", "--json"]
    assert helper.main(arguments) == 0
    thumbprint = json.loads(capsys.readouterr().out)["Thumbprint"]

    with _default_collection() as collection:
        (item,) = collection.search_items({"service": "entra-certificate", "username": thumbprint})
        pfx = base64.b64decode(item.get_secret())
    key, certificate, _chain = pkcs12.load_key_and_certificates(pfx, None)
    assert key is not None
    assert certificate is not None

    assert helper.main(["list", "--subject", subject, "--json"]) == 0
    assert [entry["Thumbprint"] for entry in json.loads(capsys.readouterr().out)] == [thumbprint]

    assert helper.main(["remove", "--thumbprint", thumbprint, "--yes"]) == 0
    with _default_collection() as collection:
        assert list(collection.search_items({"username": thumbprint})) == []


def test_the_real_default_keyring_is_refused_when_its_file_is_plain_text(
    helper: ModuleType,
    subject: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with _default_collection() as collection:
        name = helper._gnome_keyring_name(collection.collection_path)
    if name is None:
        pytest.skip("the default keyring is not a GNOME keyring, so it has no file to check")
    # A plain-text file named for the real default keyring, where the script looks for it.
    keyrings = tmp_path / "keyrings"
    keyrings.mkdir()
    (keyrings / f"{name}.keyring").write_bytes(b"[keyring]\ndisplay-name=Login\n")
    monkeypatch.setattr(helper, "_gnome_keyrings_folder", lambda: keyrings)

    assert helper.main(["new", "--subject", subject, "--provider", "software"]) == 1

    assert "stores secrets unencrypted on disk" in capsys.readouterr().err
    with _default_collection() as collection:
        assert list(collection.search_items({"entra-certificate-subject": subject})) == []
