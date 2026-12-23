"""Unit tests for scripts/tpm_entra_certificate.py.

The Secret Service is replaced by a fake ``secretstorage`` module holding items in memory, and
openssl by a fake that makes software keys in place of TPM ones, so nothing reaches the real
keyring or a TPM. tests/integration/test_tpm_entra_certificate.py runs the TPM provider
against a real simulator. Each test runs in an empty folder of its own, with its own TPM
folders.
"""

from __future__ import annotations

import base64
import datetime
import importlib
import json
import re
import shutil
import stat
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

pytestmark = pytest.mark.unit

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
SERVICE = "entra-certificate"


# ------------------------------------------------------------------------- fake keyring


class _SecretStorageException(Exception):
    pass


class _NotAvailable(_SecretStorageException):
    pass


class _ItemNotFound(_SecretStorageException):
    pass


class _DBusErrorResponse(Exception):
    """Stands in for jeepney's: a D-Bus error reply secretstorage has no name for."""


def _fake_jeepney_wrappers() -> ModuleType:
    """jeepney is installed with secretstorage, on Linux only; the tests run everywhere."""
    module = ModuleType("jeepney.wrappers")
    module.DBusErrorResponse = _DBusErrorResponse  # type: ignore[attr-defined]
    return module


class _Item:
    """One stored secret."""

    def __init__(
        self, keyring: _Keyring, label: str, attributes: dict[str, str], secret: bytes
    ) -> None:
        self.keyring = keyring
        self.label = label
        self.attributes = dict(attributes)
        self.secret = secret

    def get_attributes(self) -> dict[str, str]:
        return dict(self.attributes)

    def get_secret(self) -> bytes:
        self.keyring.secret_reads += 1
        return self.secret

    def delete(self) -> None:
        self.keyring.items.remove(self)


class _Keyring:
    """The default collection: items, and whether it is locked."""

    def __init__(self) -> None:
        self.items: list[_Item] = []
        self.collection_path = "/org/freedesktop/secrets/collection/login"
        self.locked = False
        self.dismiss_prompt = False
        self.ignore_prompt = False
        self.prompts = 0
        self.unlock_timeouts: list[float | None] = []
        self.secret_reads = 0
        self.available = True
        # Whether the "default" alias names a collection yet; False until one is created.
        self.has_alias = True
        # Raised by dbus_init, and by create_item: a bus socket or a D-Bus reply failing.
        self.connect_error: Exception | None = None
        self.create_error: Exception | None = None

    def is_locked(self) -> bool:
        return self.locked

    def unlock(self, timeout: float | None = None) -> bool:
        self.prompts += 1
        self.unlock_timeouts.append(timeout)
        if self.ignore_prompt:
            raise TimeoutError
        if self.dismiss_prompt:
            return True
        self.locked = False
        return False

    def search_items(self, attributes: dict[str, str]) -> Iterator[_Item]:
        assert not self.locked, "searched a locked keyring"
        for item in list(self.items):
            if attributes.items() <= item.attributes.items():
                yield item

    def create_item(
        self,
        label: str,
        attributes: dict[str, str],
        secret: bytes,
        replace: bool = False,
        content_type: str = "text/plain",
    ) -> _Item:
        assert not self.locked, "wrote to a locked keyring"
        if self.create_error is not None:
            raise self.create_error
        item = _Item(self, label, attributes, secret)
        self.items.append(item)
        return item

    def add_password(self, service: str, username: str, password: str) -> None:
        """Store an entry the way ``keyring.set_password`` does."""
        attributes = {"service": service, "username": username, "application": "Python keyring"}
        self.create_item("password", attributes, password.encode())

    def get_password(self, service: str, username: str) -> str | None:
        """Read an entry the way ``keyring.get_password`` does."""
        for item in self.search_items({"service": service, "username": username}):
            return item.get_secret().decode("utf-8")
        return None


class _Connection:
    def close(self) -> None:
        pass


def _fake_secretstorage(keyring: _Keyring) -> ModuleType:
    module = ModuleType("secretstorage")

    def dbus_init() -> _Connection:
        if keyring.connect_error is not None:
            raise keyring.connect_error
        if not keyring.available:
            raise _NotAvailable("no Secret Service on the session bus")
        return _Connection()

    def get_collection_by_alias(connection: _Connection, alias: str) -> _Keyring:
        assert alias == "default"
        if not keyring.has_alias:
            raise _ItemNotFound("no collection with the alias 'default'")
        return keyring

    def get_default_collection(connection: _Connection) -> _Keyring:
        keyring.has_alias = True
        return keyring

    module.dbus_init = dbus_init  # type: ignore[attr-defined]
    module.get_collection_by_alias = get_collection_by_alias  # type: ignore[attr-defined]
    module.get_default_collection = get_default_collection  # type: ignore[attr-defined]
    module.SecretStorageException = _SecretStorageException  # type: ignore[attr-defined]
    module.ItemNotFoundException = _ItemNotFound  # type: ignore[attr-defined]
    return module


# ------------------------------------------------------------------------- fake openssl

_NAMES = {"CN": NameOID.COMMON_NAME, "O": NameOID.ORGANIZATION_NAME, "C": NameOID.COUNTRY_NAME}


class _OpenSsl:
    """Stands in for openssl with the TPM provider: software keys, behind a TSS2 header.

    Each key it makes is kept here by file, so ``req`` can sign with it; the key file holds a
    marker, not the key.
    """

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.keys: dict[str, rsa.RSAPrivateKey] = {}
        self.fail: str | None = None
        self.subject_made: str | None = None
        self.error: type[Exception] = Exception

    def __call__(self, arguments: Sequence[str]) -> str:
        arguments = list(arguments)
        self.calls.append(arguments)
        command = arguments[0]
        if command == self.fail:
            raise self.error(f"openssl {command} failed:\nfake failure")
        if command == "genpkey":
            bits = int(_value(arguments, "-pkeyopt").removeprefix("bits:"))
            out = _value(arguments, "-out")
            self.keys[out] = rsa.generate_private_key(public_exponent=65537, key_size=bits)
            Path(out).write_text("-----BEGIN TSS2 PRIVATE KEY-----\nfake\n")
        elif command == "req":
            key = self.keys[_value(arguments, "-key")]
            name = _parse_subj(self.subject_made or _value(arguments, "-subj"))
            now = datetime.datetime.now(datetime.UTC)
            days = int(_value(arguments, "-days"))
            certificate = (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=days))
                .sign(key, hashes.SHA256())
            )
            Path(_value(arguments, "-out")).write_bytes(
                certificate.public_bytes(serialization.Encoding.PEM)
            )
        return ""

    def made(self, command: str) -> list[str]:
        """Return the arguments of the one call of a command."""
        (arguments,) = [call for call in self.calls if call[0] == command]
        return arguments


def _value(arguments: list[str], option: str) -> str:
    return arguments[arguments.index(option) + 1]


def _parse_subj(subj: str) -> x509.Name:
    rdns = []
    for part in re.split(r"(?<!\\)/", subj)[1:]:
        key, _, value = part.partition("=")
        value = re.sub(r"\\(.)", r"\1", value)
        rdns.append(x509.RelativeDistinguishedName([x509.NameAttribute(_NAMES[key], value)]))
    return x509.Name(rdns)


# The script's own check_tpm and run_openssl, before the fixture replaces them.
_ORIGINALS: dict[str, Any] = {}

POSIX_ONLY = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX file permissions; the script runs on Linux"
)


# ------------------------------------------------------------------------------ fixtures


@pytest.fixture
def keyring() -> _Keyring:
    return _Keyring()


@pytest.fixture
def openssl() -> _OpenSsl:
    return _OpenSsl()


@pytest.fixture
def helper(
    keyring: _Keyring,
    openssl: _OpenSsl,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> Iterator[ModuleType]:
    """The script as a module, on Linux, against the fakes, run in an empty folder."""
    monkeypatch.setitem(sys.modules, "secretstorage", _fake_secretstorage(keyring))
    monkeypatch.setitem(sys.modules, "jeepney", ModuleType("jeepney"))
    monkeypatch.setitem(sys.modules, "jeepney.wrappers", _fake_jeepney_wrappers())
    monkeypatch.delitem(sys.modules, "tpm_entra_certificate", raising=False)
    monkeypatch.syspath_prepend(str(SCRIPTS))
    module = importlib.import_module("tpm_entra_certificate")
    openssl.error = module.HelperError
    _ORIGINALS.update(check_tpm=module.check_tpm, run_openssl=module.run_openssl)
    monkeypatch.setattr(module, "_LINUX", True)
    monkeypatch.setattr(module, "_stdin_is_terminal", lambda: False)
    monkeypatch.setattr(module, "run_openssl", openssl)
    monkeypatch.setattr(module, "check_tpm", lambda: None)
    monkeypatch.setattr(module, "_MACHINE_FOLDER", tmp_path / "machine")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    yield module
    sys.modules.pop("tpm_entra_certificate", None)


@pytest.fixture
def user_folder(tmp_path: Path) -> Path:
    return tmp_path / "data" / "tpm-entra-certificate"


@pytest.fixture
def work(tmp_path: Path) -> Path:
    return tmp_path / "work"


def run(helper: ModuleType, *args: str) -> int:
    """Run the script with these arguments and return its exit code."""
    code: int = helper.main(list(args))
    return code


def printed(capsys: pytest.CaptureFixture[str]) -> Any:
    """Return what the script printed with --json since the last look."""
    return json.loads(capsys.readouterr().out)


def stored_pfx(keyring: _Keyring, thumbprint: str) -> tuple[Any, x509.Certificate]:
    """Read a stored PFX the way the live tests do, with keyring.get_password."""
    stored = keyring.get_password(SERVICE, thumbprint)
    assert stored is not None
    key, certificate, _chain = pkcs12.load_key_and_certificates(base64.b64decode(stored), None)
    assert certificate is not None
    return key, certificate


def sha1(certificate: x509.Certificate) -> str:
    return certificate.fingerprint(hashes.SHA1()).hex().upper()  # noqa: S303 - a thumbprint


# ----------------------------------------------------------------------- new, tpm provider


def test_new_keeps_the_key_in_the_tpm_by_default(
    helper: ModuleType,
    openssl: _OpenSsl,
    keyring: _Keyring,
    user_folder: Path,
    work: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run(helper, "new", "--subject", "my-app", "--json") == 0
    info = printed(capsys)

    genpkey = openssl.made("genpkey")
    assert genpkey[1:5] == ["-provider", "tpm2", "-provider", "default"]
    assert "bits:2048" in genpkey
    req = openssl.made("req")
    assert "?provider=tpm2" in req
    assert "keyUsage=critical,digitalSignature" in req
    assert _value(req, "-key") == _value(genpkey, "-out")
    thumbprint = info["Thumbprint"]
    assert sorted(path.name for path in user_folder.iterdir()) == [
        f"{thumbprint}.key",
        f"{thumbprint}.pem",
    ]
    certificate = x509.load_pem_x509_certificate((user_folder / f"{thumbprint}.pem").read_bytes())
    assert sha1(certificate) == thumbprint
    assert (work / "my-app.cer").read_bytes() == certificate.public_bytes(
        serialization.Encoding.DER
    )
    assert info == {
        "Subject": "CN=my-app",
        "Thumbprint": thumbprint,
        "NotAfter": certificate.not_valid_after_utc.isoformat(timespec="seconds"),
        "Provider": "tpm",
        "CerFile": str(work / "my-app.cer"),
    }
    assert keyring.items == []


@POSIX_ONLY
def test_the_tpm_files_are_readable_by_their_owner_only(
    helper: ModuleType, user_folder: Path
) -> None:
    assert run(helper, "new", "--subject", "my-app") == 0

    assert stat.S_IMODE(user_folder.stat().st_mode) == 0o700
    for file in user_folder.iterdir():
        assert stat.S_IMODE(file.stat().st_mode) == 0o600


def test_new_passes_the_key_length_and_lifetime_to_the_tpm(
    helper: ModuleType, openssl: _OpenSsl
) -> None:
    arguments = ["--subject", "my-app", "--key-length", "3072", "--valid-years", "3"]
    assert run(helper, "new", *arguments) == 0

    assert "bits:3072" in openssl.made("genpkey")
    assert 3 * 365 <= int(_value(openssl.made("req"), "-days")) <= 3 * 366


def test_a_subject_reaches_openssl_escaped_and_in_order(
    helper: ModuleType, openssl: _OpenSsl, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "CN=my app/1,O=Contoso", "--json") == 0

    assert _value(openssl.made("req"), "-subj") == "/O=Contoso/CN=my app\\/1"
    assert printed(capsys)["Subject"] == "CN=my app/1,O=Contoso"


def test_a_failed_tpm_step_leaves_nothing_behind(
    helper: ModuleType,
    openssl: _OpenSsl,
    user_folder: Path,
    work: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    openssl.fail = "req"

    assert run(helper, "new", "--subject", "my-app") == 1

    assert "openssl req failed" in capsys.readouterr().err
    assert list(user_folder.iterdir()) == []
    assert list(work.iterdir()) == []


def test_a_certificate_with_another_subject_than_asked_is_refused(
    helper: ModuleType,
    openssl: _OpenSsl,
    user_folder: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    openssl.subject_made = "/CN=someone-else"

    assert run(helper, "new", "--subject", "my-app") == 1

    assert "not 'CN=my-app'" in capsys.readouterr().err
    assert list(user_folder.iterdir()) == []


def test_new_on_the_local_machine_uses_the_machine_folder(
    helper: ModuleType, tmp_path: Path, user_folder: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "svc", "--location", "local-machine", "--json") == 0
    thumbprint = printed(capsys)["Thumbprint"]

    assert (tmp_path / "machine" / f"{thumbprint}.key").is_file()
    assert not user_folder.exists()


@POSIX_ONLY
def test_a_machine_folder_that_cannot_be_made_needs_root(
    helper: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o500)
    monkeypatch.setattr(helper, "_MACHINE_FOLDER", locked / "machine")

    assert run(helper, "new", "--subject", "svc", "--location", "local-machine") == 1

    assert "Run as root" in capsys.readouterr().err


def test_the_software_provider_cannot_be_used_for_the_local_machine(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    arguments = ["--provider", "software", "--location", "local-machine"]
    assert run(helper, "new", "--subject", "svc", *arguments) == 1

    assert "needs a signed-in user" in capsys.readouterr().err
    assert keyring.items == []


def test_new_checks_the_tpm_before_making_anything(
    helper: ModuleType,
    openssl: _OpenSsl,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def no_tpm() -> None:
        raise helper.HelperError("No TPM found")

    monkeypatch.setattr(helper, "check_tpm", no_tpm)

    assert run(helper, "new", "--subject", "my-app") == 1

    assert "No TPM found" in capsys.readouterr().err
    assert openssl.calls == []


def test_new_says_what_to_do_next(helper: ModuleType, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(helper, "new", "--subject", "my-app") == 0

    err = capsys.readouterr().err
    assert "in the TPM" in err
    assert "Next: upload" in err


# ------------------------------------------------------------------ new, software provider


def test_the_software_provider_keeps_a_pfx_in_the_keyring_and_only_the_cer_on_disk(
    helper: ModuleType,
    openssl: _OpenSsl,
    keyring: _Keyring,
    tmp_path: Path,
    work: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run(helper, "new", "--subject", "my-app", "--provider", "software", "--json") == 0
    out, err = capsys.readouterr()
    info = json.loads(out)

    key, certificate = stored_pfx(keyring, info["Thumbprint"])
    assert isinstance(key, rsa.RSAPrivateKey)
    assert key.key_size == 2048
    assert sha1(certificate) == info["Thumbprint"]
    assert info["Provider"] == "software"
    files = sorted(path.relative_to(tmp_path).as_posix() for path in tmp_path.rglob("*"))
    assert files == ["work", "work/my-app.cer"]
    assert openssl.calls == []
    assert f"service 'entra-certificate', username '{info['Thumbprint']}'" in err


def test_a_software_certificate_is_a_signing_certificate_for_the_years_asked(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    arguments = ["--provider", "software", "--key-length", "3072", "--valid-years", "3"]
    assert run(helper, "new", "--subject", "my-app", *arguments, "--json") == 0

    key, certificate = stored_pfx(keyring, printed(capsys)["Thumbprint"])
    assert key.key_size == 3072
    usage = certificate.extensions.get_extension_for_class(x509.KeyUsage)
    assert usage.critical
    assert usage.value.digital_signature
    assert not usage.value.key_encipherment
    lifetime = certificate.not_valid_after_utc - datetime.datetime.now(datetime.UTC)
    assert datetime.timedelta(days=3 * 365 - 2) < lifetime <= datetime.timedelta(days=3 * 366)
    key.sign(b"proof", padding.PKCS1v15(), hashes.SHA256())


def test_the_software_provider_needs_the_keyring(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    keyring.available = False

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 1

    assert "Cannot reach the keyring" in capsys.readouterr().err


@pytest.mark.regression
def test_a_bus_socket_that_cannot_be_used_is_reported(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    # A tmux or SSH session that outlived the desktop session's bus socket.
    keyring.connect_error = FileNotFoundError(2, "No such file or directory")

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 1

    assert "Cannot reach the keyring" in capsys.readouterr().err


@pytest.mark.regression
def test_a_dbus_error_reply_to_the_write_is_reported(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    # A keyring such as KeePassXC or KWallet denying this client.
    keyring.create_error = _DBusErrorResponse("org.freedesktop.DBus.Error.AccessDenied")

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 1

    err = capsys.readouterr().err
    assert "Cannot reach the keyring" in err
    assert "AccessDenied" in err
    assert keyring.items == []


def test_a_failed_cer_write_is_not_reported_as_the_keyrings(
    helper: ModuleType,
    keyring: _Keyring,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The .cer file is written while the keyring is open; its error is its own.
    real_open = Path.open

    def racing_open(path: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if path.suffix == ".cer":
            raise FileExistsError(17, "File exists", str(path))
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", racing_open)

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 1

    err = capsys.readouterr().err
    assert "File exists" in err
    assert "Cannot reach the keyring" not in err


def test_a_locked_keyring_is_unlocked_with_its_prompt(
    helper: ModuleType, keyring: _Keyring
) -> None:
    keyring.locked = True

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 0

    assert keyring.prompts == 1
    assert len(keyring.items) == 1


def test_a_dismissed_unlock_prompt_is_an_error(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    keyring.locked = True
    keyring.dismiss_prompt = True

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 1

    assert "keyring is locked" in capsys.readouterr().err


def test_the_unlock_prompt_waits_a_limited_time(helper: ModuleType, keyring: _Keyring) -> None:
    keyring.locked = True

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 0

    assert keyring.unlock_timeouts == [helper._UNLOCK_TIMEOUT_SECONDS]


def test_an_unanswered_unlock_prompt_is_an_error(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    keyring.locked = True
    keyring.ignore_prompt = True

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 1

    assert "was not answered within 120 seconds" in capsys.readouterr().err
    assert keyring.items == []


def _keyring_file(tmp_path: Path, name: str, content: bytes) -> Path:
    """Write a GNOME keyring file where the script looks for it (XDG_DATA_HOME is tmp/data)."""
    folder = tmp_path / "data" / "keyrings"
    folder.mkdir(parents=True, exist_ok=True)
    file = folder / f"{name}.keyring"
    file.write_bytes(content)
    return file


@pytest.mark.regression
def test_a_plain_text_default_keyring_gets_no_private_key(
    helper: ModuleType, keyring: _Keyring, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    file = _keyring_file(tmp_path, "login", b"[keyring]\ndisplay-name=Login\n")

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 1

    err = capsys.readouterr().err
    assert "stores secrets unencrypted on disk" in err
    assert str(file) in err
    assert "--provider tpm" in err
    assert keyring.items == []
    assert not (tmp_path / "work" / "my-app.cer").exists()


def test_a_plain_text_keyring_is_found_by_its_escaped_name(
    helper: ModuleType, keyring: _Keyring, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    keyring.collection_path = "/org/freedesktop/secrets/collection/Default_5fkeyring"
    _keyring_file(tmp_path, "Default_keyring", b"")

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 1

    assert "stores secrets unencrypted on disk" in capsys.readouterr().err
    assert keyring.items == []


def test_an_encrypted_default_keyring_gets_the_private_key(
    helper: ModuleType, keyring: _Keyring, tmp_path: Path
) -> None:
    _keyring_file(tmp_path, "login", b"GnomeKeyring\n\r\0\n" + b"\x00" * 16)

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 0

    assert len(keyring.items) == 1


def test_a_keyring_with_no_gnome_file_gets_the_private_key(
    helper: ModuleType, keyring: _Keyring
) -> None:
    # KWallet, KeePassXC: no GNOME Keyring file to check, so the check passes.
    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 0

    assert len(keyring.items) == 1


def test_a_plain_text_keyring_can_still_be_listed_and_emptied(
    helper: ModuleType, keyring: _Keyring, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "my-app", "--provider", "software", "--json") == 0
    thumbprint = printed(capsys)["Thumbprint"]
    _keyring_file(tmp_path, "login", b"[keyring]\n")

    assert run(helper, "list", "--json") == 0
    assert [entry["Thumbprint"] for entry in printed(capsys)] == [thumbprint]
    assert run(helper, "remove", "--thumbprint", thumbprint, "--yes") == 0
    assert keyring.items == []


def test_an_unreadable_keyring_file_is_an_error(
    helper: ModuleType,
    keyring: _Keyring,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    file = _keyring_file(tmp_path, "login", b"GnomeKeyring\n\r\0\n")
    real_open = open

    def refusing_open(path: Any, *args: Any, **kwargs: Any) -> Any:
        if Path(path) == file:
            raise PermissionError(13, "Permission denied")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", refusing_open)

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 1

    assert "Cannot tell whether the default keyring stores secrets encrypted" in (
        capsys.readouterr().err
    )
    assert keyring.items == []


def test_a_default_keyring_made_on_first_use_is_resolved_and_used(
    helper: ModuleType, keyring: _Keyring
) -> None:
    keyring.has_alias = False

    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 0

    assert keyring.has_alias
    assert len(keyring.items) == 1


# ------------------------------------------------------------------------- new, both


def test_a_subject_already_kept_by_either_provider_is_refused(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "my-app", "--path", "first.cer") == 0
    capsys.readouterr()

    assert run(helper, "new", "--subject", "MY-APP", "--provider", "software") == 1

    assert "already has subject 'CN=MY-APP'" in capsys.readouterr().err
    assert keyring.items == []


def test_new_with_a_missing_folder_makes_nothing(
    helper: ModuleType, openssl: _OpenSsl, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "my-app", "--export-path", "nowhere/my.cer") == 1

    assert "Export folder does not exist" in capsys.readouterr().err
    assert openssl.calls == []


def test_new_never_overwrites_a_file(
    helper: ModuleType, openssl: _OpenSsl, work: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (work / "my-app.cer").write_text("keep me")

    assert run(helper, "new", "--subject", "my-app") == 1

    assert "already exists" in capsys.readouterr().err
    assert (work / "my-app.cer").read_text() == "keep me"
    assert openssl.calls == []


def test_an_existing_folder_gets_the_common_name_inside_it(
    helper: ModuleType, work: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (work / "certs").mkdir()

    assert run(helper, "new", "--subject", "CN=my app/1", "--path", "certs", "--json") == 0

    assert printed(capsys)["CerFile"] == str(work / "certs" / "my_app_1.cer")


def test_a_path_ending_in_a_slash_must_be_an_existing_folder(
    helper: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "my-app", "--path", "certs/") == 1

    assert "Export folder does not exist" in capsys.readouterr().err


# ------------------------------------------------------------------------------------ list


def test_list_shows_both_providers_by_expiry_without_reading_a_private_key(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "long", "--valid-years", "5", "--path", "a.cer") == 0
    software = ["--provider", "software", "--valid-years", "1", "--path", "b.cer"]
    assert run(helper, "new", "--subject", "short", *software) == 0
    capsys.readouterr()
    reads = keyring.secret_reads

    assert run(helper, "list", "--json") == 0

    listed = printed(capsys)
    assert [(info["Subject"], info["Provider"]) for info in listed] == [
        ("CN=short", "software"),
        ("CN=long", "tpm"),
    ]
    assert set(listed[0]) == {"Subject", "Thumbprint", "NotAfter", "Provider"}
    assert keyring.secret_reads == reads


def test_no_command_lists(helper: ModuleType, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(helper, "new", "--subject", "my-app", "--json") == 0
    thumbprint = printed(capsys)["Thumbprint"]

    assert run(helper) == 0

    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == ["Subject", "Thumbprint", "NotAfter", "Provider"]
    subject, listed_thumbprint, _not_after, provider = lines[-1].split()
    assert (subject, listed_thumbprint, provider) == ("CN=my-app", thumbprint, "tpm")


def test_list_leaves_out_other_entries_and_stray_files(
    helper: ModuleType,
    keyring: _Keyring,
    user_folder: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    keyring.add_password(SERVICE, "client-secret", "not a certificate")
    assert run(helper, "new", "--subject", "my-app", "--json") == 0
    thumbprint = printed(capsys)["Thumbprint"]
    (user_folder / f"{thumbprint}.key").unlink()

    assert run(helper, "list", "--json") == 0

    assert printed(capsys) == []


def test_list_without_the_keyring_shows_the_tpm_certificates(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "my-app") == 0
    capsys.readouterr()
    keyring.available = False

    assert run(helper, "list", "--json") == 0

    out, err = capsys.readouterr()
    assert [info["Subject"] for info in json.loads(out)] == ["CN=my-app"]
    assert "warning: The keyring was not read" in err


def test_the_local_machine_lists_its_own_folder_and_no_keyring(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "user", "--provider", "software") == 0
    assert run(helper, "new", "--subject", "svc", "--location", "local-machine", "--path", "s") == 0
    capsys.readouterr()

    assert run(helper, "list", "--location", "local-machine", "--json") == 0

    assert [info["Subject"] for info in printed(capsys)] == ["CN=svc"]


def test_list_by_subject_and_by_thumbprint(
    helper: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "one", "--path", "a.cer", "--json") == 0
    one = printed(capsys)
    assert run(helper, "new", "--subject", "two", "--path", "b.cer") == 0
    capsys.readouterr()

    assert run(helper, "list", "--subject", "One", "--json") == 0
    assert [info["Thumbprint"] for info in printed(capsys)] == [one["Thumbprint"]]
    spaced = " ".join(one["Thumbprint"][i : i + 2] for i in range(0, 40, 2)).lower()
    assert run(helper, "list", "--thumbprint", "\u200e" + spaced, "--json") == 0
    assert [info["Subject"] for info in printed(capsys)] == ["CN=one"]


def test_an_empty_list_prints_nothing(
    helper: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper) == 0

    assert capsys.readouterr().out == ""


def test_a_thumbprint_of_the_wrong_length_is_refused(
    helper: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "list", "--thumbprint", "ABC") == 1

    assert "is not a SHA-1 thumbprint" in capsys.readouterr().err


# ---------------------------------------------------------------------------------- export


@pytest.mark.parametrize("provider", ["tpm", "software"])
def test_export_writes_the_public_certificate_only(
    helper: ModuleType, provider: str, work: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "my-app", "--provider", provider, "--path", "a.cer") == 0
    capsys.readouterr()

    assert run(helper, "export", "--subject", "my-app", "--json") == 0

    info = printed(capsys)
    assert info["CerFile"] == str(work / "my-app.cer")
    assert info["Provider"] == provider
    assert (work / "my-app.cer").read_bytes() == (work / "a.cer").read_bytes()


def test_export_of_a_subject_nobody_has_fails(
    helper: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "export", "--subject", "nobody") == 1

    assert "No certificate has subject 'CN=nobody'" in capsys.readouterr().err


def test_a_missing_certificate_says_the_keyring_was_not_read(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    keyring.available = False

    assert run(helper, "export", "--subject", "nobody") == 1

    assert "The keyring was not read" in capsys.readouterr().err.splitlines()[-1]


def test_two_certificates_with_one_subject_are_listed_by_thumbprint(
    helper: ModuleType, keyring: _Keyring, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "my-app", "--path", "a.cer", "--json") == 0
    tpm = printed(capsys)["Thumbprint"]
    # A second one with the same subject, made outside the script.
    _certificate, pfx = helper.make_software_certificate("CN=my-app", 2048, 1)
    keyring.create_item(
        "copy",
        {
            "service": SERVICE,
            "username": "0" * 40,
            "application": "entra-certificate",
            "entra-certificate-subject": "CN=my-app",
            "entra-certificate-not-after": "2030-01-01T00:00:00+00:00",
        },
        base64.b64encode(pfx),
    )

    assert run(helper, "export", "--subject", "my-app") == 1

    err = capsys.readouterr().err
    assert "2 certificates have subject 'CN=my-app'" in err
    assert tpm in err
    assert "0" * 40 in err


def test_an_entry_holding_no_pfx_cannot_be_exported(
    helper: ModuleType, keyring: _Keyring, work: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    arguments = ["--provider", "software", "--path", "first.cer"]
    assert run(helper, "new", "--subject", "my-app", *arguments) == 0
    capsys.readouterr()
    keyring.items[0].secret = b"bm90IGEgcGZ4"  # base64, but of no PFX

    assert run(helper, "export", "--subject", "my-app") == 1

    assert "is no PFX" in capsys.readouterr().err
    assert not (work / "my-app.cer").exists()


# ---------------------------------------------------------------------------------- remove


def test_remove_deletes_the_tpm_files(
    helper: ModuleType, user_folder: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "my-app") == 0
    capsys.readouterr()

    assert run(helper, "remove", "--subject", "my-app", "--yes") == 0

    assert list(user_folder.iterdir()) == []
    assert "app registration" in capsys.readouterr().err


def test_remove_deletes_the_keyring_entry_and_nothing_else(
    helper: ModuleType, keyring: _Keyring
) -> None:
    keyring.add_password(SERVICE, "client-secret", "kept")
    assert run(helper, "new", "--subject", "my-app", "--provider", "software") == 0

    assert run(helper, "remove", "--subject", "my-app", "--yes") == 0

    assert [item.attributes["username"] for item in keyring.items] == ["client-secret"]


def test_remove_asks_first(
    helper: ModuleType, user_folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run(helper, "new", "--subject", "my-app") == 0
    monkeypatch.setattr(helper, "_stdin_is_terminal", lambda: True)
    answers = iter(["n", "y"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))

    assert run(helper, "remove", "--subject", "my-app") == 0
    assert len(list(user_folder.iterdir())) == 2

    assert run(helper, "remove", "--subject", "my-app") == 0
    assert list(user_folder.iterdir()) == []


def test_remove_with_no_one_to_ask_needs_yes(
    helper: ModuleType, user_folder: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "my-app") == 0
    capsys.readouterr()

    assert run(helper, "remove", "--subject", "my-app") == 1

    assert "--yes" in capsys.readouterr().err
    assert len(list(user_folder.iterdir())) == 2


# --------------------------------------------------------------------------- check_tpm


@pytest.fixture
def tpm_checks(
    helper: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> tuple[ModuleType, Path]:
    """The real check_tpm, with openssl answering and a device file of the test's own."""
    monkeypatch.setattr(helper, "check_tpm", _ORIGINALS["check_tpm"])
    device = tmp_path / "tpmrm0"
    monkeypatch.setattr(helper, "_TPM_DEVICES", (device,))
    monkeypatch.delenv("TPM2OPENSSL_TCTI", raising=False)
    return helper, device


def _check(helper: ModuleType) -> str:
    try:
        helper.check_tpm()
    except helper.HelperError as exc:
        return str(exc)
    return ""


@pytest.fixture
def modules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An OpenSSL modules folder of the test's own, named by OPENSSL_MODULES."""
    folder = tmp_path / "ossl-modules"
    folder.mkdir()
    monkeypatch.setenv("OPENSSL_MODULES", str(folder))
    return folder


def test_the_tpm_provider_is_found_by_its_module_file(
    helper: ModuleType, modules: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert not helper.tpm_provider_installed()

    (modules / "tpm2.so").write_text("")
    assert helper.tpm_provider_installed()


def test_without_openssl_modules_the_folder_openssl_names_is_searched(
    helper: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OPENSSL_MODULES", raising=False)
    (tmp_path / "tpm2.so").write_text("")
    answers = {"version": f'MODULESDIR: "{tmp_path}"\n'}
    monkeypatch.setattr(helper, "run_openssl", lambda arguments: answers[arguments[0]])
    assert helper.tpm_provider_installed()

    answers["version"] = "no modules folder named\n"
    assert not helper.tpm_provider_installed()


def test_a_missing_tpm_provider_names_the_package(
    tpm_checks: tuple[ModuleType, Path], modules: Path
) -> None:
    helper, _device = tpm_checks

    assert "install the tpm2-openssl package" in _check(helper)


def test_no_tpm_device_suggests_the_software_provider(
    tpm_checks: tuple[ModuleType, Path], modules: Path
) -> None:
    helper, _device = tpm_checks
    (modules / "tpm2.so").write_text("")

    assert "Use --provider software" in _check(helper)


@POSIX_ONLY
def test_a_tpm_device_this_account_cannot_use_names_the_group(
    tpm_checks: tuple[ModuleType, Path], modules: Path
) -> None:
    helper, device = tpm_checks
    (modules / "tpm2.so").write_text("")
    device.write_text("")
    device.chmod(0o000)

    assert "tss" in _check(helper)


def test_a_usable_tpm_device_or_a_tcti_passes(
    tpm_checks: tuple[ModuleType, Path], modules: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    helper, device = tpm_checks
    (modules / "tpm2.so").write_text("")
    device.write_text("")

    assert _check(helper) == ""
    device.unlink()
    monkeypatch.setenv("TPM2OPENSSL_TCTI", "swtpm:port=2321")
    assert _check(helper) == ""


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
def test_run_openssl_reports_what_openssl_said(helper: ModuleType) -> None:
    with pytest.raises(helper.HelperError, match="openssl genpkey failed"):
        _ORIGINALS["run_openssl"](["genpkey", "-algorithm", "NO-SUCH-ALGORITHM"])


def test_run_openssl_needs_openssl(helper: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(helper.shutil, "which", lambda name: None)

    with pytest.raises(helper.HelperError, match="openssl is not installed"):
        _ORIGINALS["run_openssl"](["version"])


# ------------------------------------------------------------------------- arguments


@pytest.mark.parametrize(
    "arguments",
    [
        ["new"],
        ["new", "--subject", "a", "--thumbprint", "0" * 40],
        ["export"],
        ["export", "--subject", "a", "--thumbprint", "0" * 40],
        ["remove"],
        ["list", "--path", "a.cer"],
        ["new", "--subject", "a", "--yes"],
        ["new", "--subject", "a", "--valid-years", "11"],
        ["new", "--subject", "a", "--key-length", "1024"],
        ["new", "--subject", "a", "--provider", "cng"],
        ["list", "--location", "everywhere"],
    ],
    ids=lambda arguments: " ".join(arguments),
)
def test_arguments_that_do_not_go_together_are_refused(
    helper: ModuleType, openssl: _OpenSsl, arguments: list[str]
) -> None:
    with pytest.raises(SystemExit) as caught:
        run(helper, *arguments)

    assert caught.value.code == 2
    assert openssl.calls == []


def test_a_subject_that_is_no_distinguished_name_is_refused(
    helper: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(helper, "new", "--subject", "NOSUCHATTRIBUTE=x") == 1

    assert "is not a subject" in capsys.readouterr().err


def test_it_runs_on_linux_only(
    helper: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(helper, "_LINUX", False)

    assert run(helper, "list") == 1

    assert "needs Linux" in capsys.readouterr().err


def test_a_leap_day_certificate_expires_on_the_28th(helper: ModuleType) -> None:
    leap_day = datetime.datetime(2028, 2, 29, 12, tzinfo=datetime.UTC)

    assert helper.not_after(leap_day, 1) == datetime.datetime(2029, 2, 28, 12, tzinfo=datetime.UTC)
