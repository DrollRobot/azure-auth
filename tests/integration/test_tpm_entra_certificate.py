"""Integration tests for scripts/tpm_entra_certificate.py's TPM provider, against a real TPM.

The TPM is a simulator (swtpm) that each test starts on free localhost ports, with its state
in the test's temporary folder; OpenSSL's TPM provider (tpm2-openssl) reaches it through
TPM2OPENSSL_TCTI. Where either is missing, CI included, the tests skip. The keyring is
replaced by an empty one, so nothing reaches the real keyring. The rest of the script is
covered in tests/test_tpm_entra_certificate.py.
"""

from __future__ import annotations

import base64
import contextlib
import importlib
import json
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

pytestmark = pytest.mark.integration

SCRIPTS = Path(__file__).resolve().parent.parent.parent / "scripts"
_PROVIDERS = ["-provider", "tpm2", "-provider", "default"]

# TPMA_OBJECT bits (TPM 2.0 Part 2, 8.3): the key cannot leave this TPM, nor its parent.
_FIXED_TPM = 0x00000002
_FIXED_PARENT = 0x00000010
_SENSITIVE_DATA_ORIGIN = 0x00000020
_SIGN = 0x00040000


def _missing() -> str | None:
    """Say what is missing to run a TPM simulator, or None when nothing is."""
    if not sys.platform.startswith("linux"):
        return "the script runs on Linux only"
    if shutil.which("swtpm") is None:
        return "swtpm is not installed"
    if shutil.which("openssl") is None:
        return "openssl is not installed"
    result = subprocess.run(  # noqa: S603 - a fixed program and arguments
        [_program("openssl"), "version", "-m"],
        capture_output=True,
        text=True,
        check=False,
    )
    match = re.search(r'MODULESDIR: "([^"]*)"', result.stdout)
    # Looked for, not loaded: OpenSSL cannot load it until a TPM answers.
    if match is None or not (Path(match.group(1)) / "tpm2.so").is_file():
        return "OpenSSL's TPM provider (tpm2-openssl) is not installed"
    return None


def _program(name: str) -> str:
    """Return a program's full path; _missing has made sure it is on PATH."""
    found = shutil.which(name)
    assert found is not None, f"{name} is not on PATH"
    return found


def _free_ports() -> int:
    """Return a free localhost port whose next port is free too.

    The swtpm TCTI reaches the simulator's control channel on the port after its own.
    """
    for _attempt in range(100):
        with socket.socket() as first, socket.socket() as second:
            first.bind(("127.0.0.1", 0))
            port: int = first.getsockname()[1]
            try:
                second.bind(("127.0.0.1", port + 1))
            except OSError:
                continue
            return port
    pytest.fail("found no two free ports in a row")


# The control channel's shutdown command (swtpm's CMD_SHUTDOWN). Ubuntu's AppArmor profile
# for swtpm lets it receive no signal from the tests, so this is how it is stopped.
_CMD_SHUTDOWN = struct.pack(">I", 3)


def _shut_down(control: int) -> None:
    with socket.create_connection(("127.0.0.1", control), 5) as channel:
        channel.sendall(_CMD_SHUTDOWN)
        channel.recv(4)


@pytest.fixture
def tpm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    """Run a TPM simulator for the test, and point OpenSSL's TPM provider at it.

    Yields:
        The TCTI that reaches it.
    """
    reason = _missing()
    if reason:
        pytest.skip(reason)
    state = tmp_path / "swtpm"
    state.mkdir()
    port = _free_ports()
    control = port + 1
    process = subprocess.Popen(  # noqa: S603 - a fixed program, arguments built here
        [
            _program("swtpm"),
            "socket",
            "--tpm2",
            "--tpmstate",
            f"dir={state}",
            "--server",
            f"type=tcp,port={port},bindaddr=127.0.0.1",
            "--ctrl",
            f"type=tcp,port={control},bindaddr=127.0.0.1",
            "--flags",
            "not-need-init,startup-clear",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 10
        while True:
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), 1):
                break
            if time.monotonic() > deadline or process.poll() is not None:
                pytest.fail("the TPM simulator did not start")
            time.sleep(0.05)
        tcti = f"swtpm:host=127.0.0.1,port={port}"
        monkeypatch.setenv("TPM2OPENSSL_TCTI", tcti)
        yield tcti
    finally:
        with contextlib.suppress(OSError):
            _shut_down(control)
        process.wait(timeout=10)


class _EmptyCollection:
    """A keyring with nothing in it, so the real one is never opened."""

    def search_items(self, attributes: dict[str, str]) -> Iterator[Any]:
        return iter(())


@pytest.fixture
def helper(tpm: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[ModuleType]:
    """The script as a module, with its own TPM folder and an empty keyring."""
    monkeypatch.syspath_prepend(str(SCRIPTS))
    monkeypatch.delitem(sys.modules, "tpm_entra_certificate", raising=False)
    module = importlib.import_module("tpm_entra_certificate")

    @contextlib.contextmanager
    def empty_keyring() -> Iterator[Any]:
        yield module.KeyringEntries(_EmptyCollection())

    monkeypatch.setattr(module, "open_keyring", empty_keyring)
    monkeypatch.setattr(module, "_stdin_is_terminal", lambda: False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    yield module
    sys.modules.pop("tpm_entra_certificate", None)


def _der_children(data: bytes) -> list[bytes]:
    """Split a DER SEQUENCE into the values of its elements."""

    def length(at: int) -> tuple[int, int]:
        first = data[at]
        if first < 0x80:
            return first, at + 1
        count = first & 0x7F
        return int.from_bytes(data[at + 1 : at + 1 + count], "big"), at + 1 + count

    size, at = length(1)
    end = at + size
    children = []
    while at < end:
        size, start = length(at + 1)
        children.append(data[start : start + size])
        at = start + size
    return children


def _object_attributes(key_file: Path) -> int:
    """Read the TPM object attributes from a TSS2 PRIVATE KEY file's public area."""
    lines = key_file.read_text().splitlines()
    assert lines[0] == "-----BEGIN TSS2 PRIVATE KEY-----"
    der = base64.b64decode("".join(line for line in lines if not line.startswith("-----")))
    # TSSPrivKey: type, emptyAuth, parent, pubkey, privkey. The pubkey is a TPM2B_PUBLIC:
    # size (2 bytes), type (2), nameAlg (2), objectAttributes (4).
    public = _der_children(der)[3]
    return int.from_bytes(public[6:10], "big")


def _new(helper: ModuleType, capsys: pytest.CaptureFixture[str], *args: str) -> dict[str, str]:
    assert helper.main(["new", "--subject", "my-app", "--json", *args]) == 0
    info: dict[str, str] = json.loads(capsys.readouterr().out)
    return info


def test_the_key_is_made_in_the_tpm_and_cannot_leave_it(
    helper: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    info = _new(helper, capsys)

    key_file = tmp_path / "data" / "tpm-entra-certificate" / f"{info['Thumbprint']}.key"
    attributes = _object_attributes(key_file)
    assert attributes & _FIXED_TPM
    assert attributes & _FIXED_PARENT
    assert attributes & _SENSITIVE_DATA_ORIGIN
    assert attributes & _SIGN


def test_the_certificate_is_signed_by_the_tpm_key_and_uploadable(
    helper: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    info = _new(helper, capsys, "--valid-years", "1")

    certificate = x509.load_der_x509_certificate(Path(info["CerFile"]).read_bytes())
    public_key = certificate.public_key()
    assert isinstance(public_key, rsa.RSAPublicKey)
    assert public_key.key_size == 2048
    public_key.verify(
        certificate.signature,
        certificate.tbs_certificate_bytes,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    assert certificate.subject.rfc4514_string() == "CN=my-app"
    usage = certificate.extensions.get_extension_for_class(x509.KeyUsage)
    assert usage.critical
    assert usage.value.digital_signature
    assert not usage.value.key_encipherment
    assert info["Provider"] == "tpm"


@pytest.mark.parametrize("pad_mode", ["pkcs1", "pss"])
def test_the_tpm_key_signs_for_a_sign_in(
    helper: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str], pad_mode: str
) -> None:
    """An Entra client assertion is signed RS256 (PKCS#1 v1.5) or PS256 (PSS), SHA-256."""
    info = _new(helper, capsys)
    key_file = tmp_path / "data" / "tpm-entra-certificate" / f"{info['Thumbprint']}.key"
    data = tmp_path / "assertion"
    data.write_bytes(b"header.claims")
    signature = tmp_path / "signature"
    options = ["-pkeyopt", f"rsa_padding_mode:{pad_mode}"]
    if pad_mode == "pss":
        options += ["-pkeyopt", "rsa_pss_saltlen:digest"]

    subprocess.run(  # noqa: S603 - a fixed program, arguments built here
        [_program("openssl"), "pkeyutl", "-sign", *_PROVIDERS, "-inkey", str(key_file),
         "-rawin", "-digest", "sha256", *options, "-in", str(data), "-out", str(signature)],
        check=True,
        capture_output=True,
    )  # fmt: skip

    certificate = x509.load_der_x509_certificate(Path(info["CerFile"]).read_bytes())
    public_key = certificate.public_key()
    assert isinstance(public_key, rsa.RSAPublicKey)
    chosen = (
        padding.PKCS1v15()
        if pad_mode == "pkcs1"
        else padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    )
    public_key.verify(signature.read_bytes(), data.read_bytes(), chosen, hashes.SHA256())


def test_list_export_and_remove_work_with_the_tpm_certificate(
    helper: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    info = _new(helper, capsys, "--path", "first.cer")

    assert helper.main(["list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == [
        {key: value for key, value in info.items() if key != "CerFile"}
    ]
    assert helper.main(["export", "--thumbprint", info["Thumbprint"], "--path", "again.cer"]) == 0
    work = tmp_path / "work"
    assert (work / "again.cer").read_bytes() == (work / "first.cer").read_bytes()
    assert helper.main(["remove", "--subject", "my-app", "--yes"]) == 0
    assert list((tmp_path / "data" / "tpm-entra-certificate").iterdir()) == []


def test_the_certificate_is_the_one_its_public_part_names(
    helper: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    info = _new(helper, capsys)

    pem = tmp_path / "data" / "tpm-entra-certificate" / f"{info['Thumbprint']}.pem"
    certificate = x509.load_pem_x509_certificate(pem.read_bytes())
    assert Path(info["CerFile"]).read_bytes() == certificate.public_bytes(
        serialization.Encoding.DER
    )
