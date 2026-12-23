# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=42", "jeepney>=0.6", "secretstorage>=3.5"]
# ///
"""Create, list, export and remove TPM-backed certificates for Entra ID app sign-in, on Linux.

An Entra ID app registration can sign in with a certificate. The app registration holds the
public certificate. The machine that signs in holds the private key and signs with it.

This is the Linux counterpart of TPMEntraCertificate.ps1. It does one of four things:

  new      Create a self-signed RSA certificate, then write its public certificate to a .cer
           file, to upload to the app registration. The key usage is Digital Signature.
  list     List the certificates. The script does this when no command is given.
  export   Write the public certificate of one certificate to a .cer file.
  remove   Delete one certificate and its private key. The script asks first.

export and remove act on exactly one certificate, chosen by --subject or --thumbprint. When
more than one certificate has the subject, the script stops and lists their thumbprints.

Where the private key is kept, chosen with --provider:

  tpm       (default) In the TPM chip. The key is created inside the TPM and cannot leave
            it: the key file the script keeps is encrypted by the TPM, and no other machine
            can use it. Needs a TPM, and OpenSSL's TPM provider (on Ubuntu, the tpm2-openssl
            package). The account needs access to the TPM device: on most distributions,
            membership of the tss group. The script keeps <thumbprint>.key (the key file)
            and <thumbprint>.pem (the certificate) in its folder.
  software  In the desktop keyring (the Secret Service: GNOME Keyring, KWallet), for a
            machine without a TPM. The key is encrypted with the login password, but it can
            be exported: while the keyring is unlocked, any program running as the user can
            read it. The entry is service "entra-certificate", username the thumbprint, and
            as the password a PFX holding the certificate and its key, base64-encoded, with
            no password of its own. The script refuses to create one when the default
            keyring is a GNOME keyring with an empty password or none: GNOME Keyring keeps
            such a keyring as a plain-text file, so the key would be on disk unencrypted.

Where the certificates are kept, chosen with --location:

  current-user   (default) For the account running the script: the TPM key files in
                 ~/.local/share/tpm-entra-certificate (or under $XDG_DATA_HOME), and the
                 keyring.
  local-machine  For a service account: the TPM key files in /var/lib/tpm-entra-certificate.
                 Creating or removing one needs root. Then give the service account read
                 access to the two files, and access to the TPM device. A keyring needs a
                 signed-in user, so --provider software cannot be used here.

new and export print Subject, Thumbprint, NotAfter, Provider and CerFile; list prints one row
per certificate, without CerFile; --json prints JSON instead of a table. remove prints nothing.
Next steps and errors go to stderr.

This is a standalone utility. It depends on no particular project, and can be copied and used
as it is: uv installs the Python packages it needs. It runs on Linux only.

Arguments:
  --subject      The certificate's subject. A name without "=" gets "CN=" in front, so
                 "my-app" means "CN=my-app". Subjects are compared whole, ignoring case.
                   new             The new certificate's subject. No certificate in the
                                   location may have it already.
                   list            List only the certificates with this subject.
                   export, remove  The certificate to act on.
  --thumbprint   The certificate's SHA-1 thumbprint: 40 characters, 0-9 and A-F. Every other
                 character is removed first, so spaces and colons do no harm.
  --export-path  Where new and export write the public certificate. Alias: --path. A
                 relative path is relative to the current folder.
                   - An existing folder: the file is <common name>.cer inside it.
                   - A path that ends in /: must be an existing folder.
                   - Any other path: the file itself. Its folder must exist.
                 Default: <common name>.cer in the current folder. The script never creates
                 a folder for it, and never overwrites a file.
  --provider     new only. "tpm" (default) or "software"; see above.
  --key-length   new only. RSA key length in bits: 2048 (default), 3072 or 4096. Many TPMs
                 accept 2048 only.
  --valid-years  new only. Certificate lifetime in years, 1 to 10. Default: 2.
  --location     "current-user" (default) or "local-machine"; see above.
  --yes          remove only. Delete without asking.
  --json         Print JSON instead of a table.

The TPM provider reaches the TPM through /dev/tpmrm0, or through the TCTI that
TPM2OPENSSL_TCTI names, such as "swtpm:host=127.0.0.1,port=2321" for a TPM simulator.

Exit codes: 0 done (or nothing to do), 1 failed, 2 bad arguments.

Examples:
  uv run tpm_entra_certificate.py new --subject my-app
      Creates CN=my-app, with its private key in the TPM, and writes my-app.cer in the
      current folder.
  uv run tpm_entra_certificate.py new --subject my-app --path ./certs/
      Writes my-app.cer in the existing certs folder.
  uv run tpm_entra_certificate.py new --subject my-app --provider software
      Creates CN=my-app with its private key in the keyring, for a machine without a TPM.
  uv run tpm_entra_certificate.py
      Lists the certificates.
  uv run tpm_entra_certificate.py list --subject my-app
      Lists the certificates whose subject is CN=my-app.
  uv run tpm_entra_certificate.py export --thumbprint <thumbprint> --path ~/Desktop
      Writes the certificate's public part to <common name>.cer on the Desktop.
  uv run tpm_entra_certificate.py remove --subject my-app
      Asks, then deletes CN=my-app and its private key.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import datetime
import json
import os
import re
import shutil
import string
import subprocess
import sys
import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import secretstorage
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from jeepney.wrappers import DBusErrorResponse

SCRIPT_VERSION = "1.0.0"

_LINUX = sys.platform.startswith("linux")

# The keyring entries of the software provider: the "service" and "username" that
# keyring.get_password looks an entry up by, and the attributes that mark it as a certificate.
KEYRING_SERVICE = "entra-certificate"
_APPLICATION = "entra-certificate"
_SUBJECT_ATTRIBUTE = "entra-certificate-subject"
_NOT_AFTER_ATTRIBUTE = "entra-certificate-not-after"

# How long the keyring's unlock prompt waits for the person.
_UNLOCK_TIMEOUT_SECONDS = 120.0
# GNOME Keyring's files, as its source keeps them. An encrypted keyring's file starts with this
# header (pkcs11/secret-store/gkm-secret-binary.c). A keyring with no password is kept instead
# as a plain-text GLib key file, starting "[keyring]", with every secret in it unencrypted.
# The same check as the token cache's, in src/azure_auth/auth/cache.py: this script does not
# import the package, so a change to one belongs in the other.
_ENCRYPTED_KEYRING_HEADER = b"GnomeKeyring\n\r\0\n"
# A collection's object path is this, then its escaped name (daemon/dbus/gkd-secret-util.c).
_COLLECTION_PATH_PREFIX = "/org/freedesktop/secrets/collection/"

# The TPM provider's folders, by location.
_MACHINE_FOLDER = Path("/var/lib/tpm-entra-certificate")
_FOLDER_NAME = "tpm-entra-certificate"

# Where the TPM provider finds the TPM when TPM2OPENSSL_TCTI names none.
_TPM_DEVICES = (Path("/dev/tpmrm0"), Path("/dev/tpm0"))
# OpenSSL loads the TPM provider for key operations, and the default one for the rest.
_TPM_PROVIDER_ARGUMENTS = ("-provider", "tpm2", "-provider", "default")


class HelperError(Exception):
    """A failure to report to the user, in place of a traceback."""


@dataclass(frozen=True)
class StoredCertificate:
    """One certificate the script keeps.

    Attributes:
        subject: The subject, as an RFC 4514 string such as ``CN=my-app``.
        thumbprint: The SHA-1 thumbprint, 40 upper-case hexadecimal characters.
        not_after: When the certificate expires, in UTC.
        provider: ``tpm`` or ``software``.
        source: Where it is kept: the certificate file of a TPM key, or the keyring entry.
    """

    subject: str
    thumbprint: str
    not_after: datetime.datetime
    provider: str
    source: Any

    def info(self, cer_file: Path | None = None) -> dict[str, str]:
        """Return what the script prints for the certificate.

        Args:
            cer_file: The .cer file written for it, by new or export.

        Returns:
            Subject, Thumbprint, NotAfter, Provider and, when given, CerFile.
        """
        info = {
            "Subject": self.subject,
            "Thumbprint": self.thumbprint,
            "NotAfter": self.not_after.isoformat(timespec="seconds"),
            "Provider": self.provider,
        }
        if cer_file is not None:
            info["CerFile"] = str(cer_file)
        return info


# ------------------------------------------------------------------------------- values


def to_subject(value: str) -> str:
    """Return a subject as an RFC 4514 distinguished name: a name without "=" gets "CN=".

    Args:
        value: A name such as ``my-app``, or a distinguished name such as ``CN=my-app``.

    Returns:
        The distinguished name, written the way the certificate's subject is.

    Raises:
        HelperError: If the value is not a distinguished name.
    """
    text = value if "=" in value else f"CN={value}"
    try:
        return x509.Name.from_rfc4514_string(text).rfc4514_string()
    except ValueError as exc:
        raise HelperError(f"'{value}' is not a subject: {exc}") from exc


def to_thumbprint(value: str) -> str:
    """Return a SHA-1 thumbprint as 40 upper-case hexadecimal characters.

    Every character other than 0-9 and A-F is removed first: spaces, colons, and the
    invisible left-to-right mark (U+200E) that Windows puts in front of a copied thumbprint.

    Args:
        value: The thumbprint as given.

    Returns:
        The thumbprint.

    Raises:
        HelperError: If the value does not hold 40 hexadecimal characters.
    """
    hexadecimal = re.sub(r"[^0-9A-Fa-f]", "", value).upper()
    if len(hexadecimal) != 40:
        raise HelperError(
            f"'{value}' is not a SHA-1 thumbprint. A thumbprint has 40 hexadecimal characters "
            f"(0-9, A-F); this has {len(hexadecimal)}."
        )
    return hexadecimal


def thumbprint_of(certificate: x509.Certificate) -> str:
    """Return a certificate's SHA-1 thumbprint, as Windows and Entra show it."""
    return certificate.fingerprint(hashes.SHA1()).hex().upper()  # noqa: S303 - it is SHA-1


def cer_file_name(subject: str, fallback: str) -> str:
    """Return the default .cer file name for a subject: its common name.

    Every character that is not a letter, digit, ".", "-" or "_" becomes "_".

    Args:
        subject: The subject, as an RFC 4514 string.
        fallback: The name to use when the subject has no common name.

    Returns:
        The file name.
    """
    names = x509.Name.from_rfc4514_string(subject).get_attributes_for_oid(NameOID.COMMON_NAME)
    name = str(names[0].value).strip() if names else fallback
    return re.sub(r"[^\w.-]", "_", name) + ".cer"


def resolve_cer_path(path: str | None, file_name: str) -> Path:
    """Turn the --export-path value into the full path of a .cer file that does not exist yet.

    A relative path is relative to the current folder. An existing folder gets ``file_name``
    inside it. A path that ends in / must be an existing folder. Any other path is the file
    itself, and its folder must exist. With no path, the file is ``file_name`` in the current
    folder. No folder is created and no file is overwritten.

    Args:
        path: The --export-path value, if given.
        file_name: The file name to use inside a folder.

    Returns:
        The file's absolute path.

    Raises:
        HelperError: If the folder does not exist, or the file already exists.
    """
    given = path or "."
    full = Path(os.path.abspath(os.path.expanduser(given)))
    if full.is_dir():
        file = full / file_name
    elif given.endswith(("/", os.sep)):
        raise HelperError(f"Export folder does not exist: {full}")
    else:
        file = full
        if not file.parent.is_dir():
            raise HelperError(f"Export folder does not exist: {file.parent}")
    if file.exists():
        raise HelperError(f"{file} already exists. Delete it, or give another --export-path.")
    return file


def not_after(now: datetime.datetime, valid_years: int) -> datetime.datetime:
    """Return the expiry date ``valid_years`` from now; 29 February becomes 28 February."""
    try:
        return now.replace(year=now.year + valid_years)
    except ValueError:
        return now.replace(year=now.year + valid_years, day=28)


def _key_usage() -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )


# ---------------------------------------------------------------------------- tpm provider


def tpm_folder(location: str) -> Path:
    """Return the folder the TPM provider keeps its files in, for a location.

    Args:
        location: ``current-user`` or ``local-machine``.

    Returns:
        The folder. It may not exist yet.
    """
    if location == "local-machine":
        return _MACHINE_FOLDER
    data_home = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return Path(data_home) / _FOLDER_NAME


def run_openssl(arguments: Sequence[str]) -> str:
    """Run openssl, with its output kept back unless it fails.

    Args:
        arguments: The arguments after ``openssl``.

    Returns:
        What it printed on stdout.

    Raises:
        HelperError: If openssl is missing, or fails.
    """
    executable = shutil.which("openssl")
    if executable is None:
        raise HelperError("openssl is not installed.")
    result = subprocess.run(  # noqa: S603 - fixed program, arguments built by the script
        [executable, *arguments], capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise HelperError(f"openssl {arguments[0]} failed:\n{detail}")
    return result.stdout


def tpm_provider_installed() -> bool:
    """Return whether OpenSSL has its TPM provider module, tpm2.so.

    The module is looked for, not loaded: loading it opens the TPM, and fails without one.

    Returns:
        Whether the module is in OpenSSL's modules folder (OPENSSL_MODULES, or the folder
        ``openssl version -m`` names).
    """
    modules = os.environ.get("OPENSSL_MODULES")
    if not modules:
        match = re.search(r'MODULESDIR: "([^"]*)"', run_openssl(["version", "-m"]))
        if match is None:
            return False
        modules = match.group(1)
    return (Path(modules) / "tpm2.so").is_file()


def check_tpm() -> None:
    """Make sure the TPM provider can reach a TPM, before anything is created.

    Raises:
        HelperError: If OpenSSL has no TPM provider, or there is no TPM this account can use.
    """
    if not tpm_provider_installed():
        raise HelperError(
            "OpenSSL's TPM provider is not installed: on Ubuntu, install the tpm2-openssl "
            "package. Or use --provider software."
        )
    if os.environ.get("TPM2OPENSSL_TCTI"):
        return
    devices = [device for device in _TPM_DEVICES if device.exists()]
    if not devices:
        raise HelperError(
            "No TPM found: there is no /dev/tpmrm0 or /dev/tpm0. Use --provider software, "
            "or set TPM2OPENSSL_TCTI to reach another TPM."
        )
    if not any(os.access(device, os.R_OK | os.W_OK) for device in devices):
        raise HelperError(
            f"This account cannot use the TPM ({devices[0]}). Add it to the group that owns "
            "the device, usually tss (sudo usermod -aG tss $USER), then sign in again."
        )


def _subj(subject: str) -> str:
    """Return a subject in the form ``openssl req -subj`` takes: /CN=a/O=b, in DER order."""

    def escape(value: str) -> str:
        return re.sub(r"([\\/+=])", r"\\\1", value)

    rdns = []
    for rdn in x509.Name.from_rfc4514_string(subject).rdns:
        attributes = [
            f"{attribute.rfc4514_attribute_name}={escape(str(attribute.value))}"
            for attribute in rdn
        ]
        rdns.append("+".join(attributes))
    return "/" + "/".join(rdns)


class TpmFolder:
    """The TPM provider's certificates in one folder: a key file and a certificate each."""

    def __init__(self, folder: Path) -> None:
        """Use a folder.

        Args:
            folder: The folder, which may not exist yet.
        """
        self.folder = folder

    def certificates(self) -> list[StoredCertificate]:
        """Return the certificates that have their key file beside them.

        Returns:
            The certificates, in no order.
        """
        if not self.folder.is_dir():
            return []
        found = []
        for file in self.folder.glob("*.pem"):
            if not file.with_suffix(".key").is_file():
                continue
            certificate = x509.load_pem_x509_certificate(file.read_bytes())
            found.append(self._stored(certificate, file))
        return found

    @staticmethod
    def _stored(certificate: x509.Certificate, file: Path) -> StoredCertificate:
        return StoredCertificate(
            subject=certificate.subject.rfc4514_string(),
            thumbprint=thumbprint_of(certificate),
            not_after=certificate.not_valid_after_utc,
            provider="tpm",
            source=file,
        )

    def create(self, subject: str, key_length: int, valid_years: int) -> StoredCertificate:
        """Create an RSA key in the TPM and a self-signed certificate signed with it.

        The key is generated inside the TPM; the key file holds it encrypted by the TPM. Both
        files are readable by their owner only.

        Args:
            subject: The subject, as an RFC 4514 string.
            key_length: The RSA key length in bits.
            valid_years: The lifetime in years.

        Returns:
            The certificate.

        Raises:
            HelperError: If the folder cannot be made, or openssl fails.
        """
        try:
            self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        except PermissionError as exc:
            raise HelperError(f"Cannot create {self.folder}: {exc}. Run as root.") from exc
        temporary = self.folder / f".new-{uuid.uuid4().hex}"
        key_file, certificate_file = temporary.with_suffix(".key"), temporary.with_suffix(".pem")
        now = datetime.datetime.now(datetime.UTC)
        days = (not_after(now, valid_years) - now).days
        mask = os.umask(0o077)
        try:
            run_openssl(
                [
                    "genpkey",
                    *_TPM_PROVIDER_ARGUMENTS,
                    "-algorithm",
                    "RSA",
                    "-pkeyopt",
                    f"bits:{key_length}",
                    "-out",
                    str(key_file),
                ]
            )
            run_openssl(
                [
                    "req",
                    *_TPM_PROVIDER_ARGUMENTS,
                    "-propquery",
                    "?provider=tpm2",
                    "-new",
                    "-x509",
                    "-key",
                    str(key_file),
                    "-subj",
                    _subj(subject),
                    "-days",
                    str(days),
                    "-sha256",
                    "-addext",
                    "keyUsage=critical,digitalSignature",
                    "-addext",
                    "basicConstraints=critical,CA:FALSE",
                    "-out",
                    str(certificate_file),
                ]
            )
            certificate = x509.load_pem_x509_certificate(certificate_file.read_bytes())
            if certificate.subject.rfc4514_string() != subject:
                raise HelperError(
                    f"openssl made the subject {certificate.subject.rfc4514_string()!r}, "
                    f"not {subject!r}."
                )
            thumbprint = thumbprint_of(certificate)
            final = self.folder / thumbprint
            key_file.rename(final.with_suffix(".key"))
            certificate_file.rename(final.with_suffix(".pem"))
        finally:
            os.umask(mask)
            key_file.unlink(missing_ok=True)
            certificate_file.unlink(missing_ok=True)
        return self._stored(certificate, final.with_suffix(".pem"))

    @staticmethod
    def public_certificate(stored: StoredCertificate) -> bytes:
        """Return a certificate's public part, DER-encoded."""
        certificate = x509.load_pem_x509_certificate(Path(stored.source).read_bytes())
        return certificate.public_bytes(serialization.Encoding.DER)

    @staticmethod
    def delete(stored: StoredCertificate) -> None:
        """Delete the certificate and its key file. The TPM itself holds nothing of it."""
        certificate_file = Path(stored.source)
        certificate_file.with_suffix(".key").unlink()
        certificate_file.unlink()


# ------------------------------------------------------------------------ software provider


def make_software_certificate(
    subject: str, key_length: int, valid_years: int
) -> tuple[x509.Certificate, bytes]:
    """Make a self-signed RSA certificate for signing, and a PFX holding it and its key.

    The key exists only in memory and, inside the returned PFX, nowhere else.

    Args:
        subject: The subject, as an RFC 4514 string.
        key_length: The RSA key length in bits.
        valid_years: The lifetime in years.

    Returns:
        The certificate, and the PFX archive with no password.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_length)
    name = x509.Name.from_rfc4514_string(subject)
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=10))
        .not_valid_after(not_after(now, valid_years))
        .add_extension(_key_usage(), critical=True)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .sign(key, hashes.SHA256())
    )
    friendly_name = cer_file_name(subject, "certificate").removesuffix(".cer").encode()
    pfx = pkcs12.serialize_key_and_certificates(
        friendly_name, key, certificate, None, serialization.NoEncryption()
    )
    return certificate, pfx


class KeyringEntries:
    """The software provider's certificates in the default keyring collection."""

    def __init__(self, collection: Any) -> None:
        """Use the collection.

        Args:
            collection: The unlocked default collection.
        """
        self._collection = collection

    def certificates(self) -> list[StoredCertificate]:
        """Return the certificates, from the entries' attributes; no private key is read.

        Returns:
            The certificates, in no order.

        Raises:
            HelperError: If the Secret Service fails to list them.
        """
        query = {"service": KEYRING_SERVICE, "application": _APPLICATION}
        found = []
        with _keyring_errors():
            entries = [
                (item, item.get_attributes()) for item in self._collection.search_items(query)
            ]
        for item, attributes in entries:
            found.append(
                StoredCertificate(
                    subject=attributes.get(_SUBJECT_ATTRIBUTE, ""),
                    thumbprint=attributes.get("username", ""),
                    not_after=datetime.datetime.fromisoformat(attributes[_NOT_AFTER_ATTRIBUTE]),
                    provider="software",
                    source=item,
                )
            )
        return found

    def create(self, subject: str, key_length: int, valid_years: int) -> StoredCertificate:
        """Make a certificate and keep it, with its private key, in the keyring as a PFX.

        Args:
            subject: The subject, as an RFC 4514 string.
            key_length: The RSA key length in bits.
            valid_years: The lifetime in years.

        Returns:
            The certificate.

        Raises:
            HelperError: If the collection is a GNOME keyring kept in plain text on disk, or
                its file cannot be read to tell.
        """
        file = _plain_text_keyring_file(self._collection.collection_path)
        if file is not None:
            raise HelperError(
                f"The default keyring stores secrets unencrypted on disk ({file}), so the "
                "private key is not kept there. Give the keyring a password, for example in "
                "Passwords and Keys (Seahorse), or make an encrypted keyring the default. Or "
                "use --provider tpm."
            )
        certificate, pfx = make_software_certificate(subject, key_length, valid_years)
        thumbprint = thumbprint_of(certificate)
        expires = certificate.not_valid_after_utc
        attributes = {
            "service": KEYRING_SERVICE,
            "username": thumbprint,
            "application": _APPLICATION,
            _SUBJECT_ATTRIBUTE: subject,
            _NOT_AFTER_ATTRIBUTE: expires.isoformat(),
        }
        with _keyring_errors():
            item = self._collection.create_item(
                f"Entra certificate {subject} ({thumbprint})",
                attributes,
                base64.b64encode(pfx),
                replace=False,
            )
        return StoredCertificate(subject, thumbprint, expires, "software", item)

    @staticmethod
    def public_certificate(stored: StoredCertificate) -> bytes:
        """Return a certificate's public part, DER-encoded, never its private key.

        Raises:
            HelperError: If the entry holds no readable PFX.
        """
        with _keyring_errors():
            secret = stored.source.get_secret()
        try:
            pfx = base64.b64decode(secret, validate=True)
            certificate = pkcs12.load_key_and_certificates(pfx, None)[1]
        except ValueError as exc:
            raise HelperError(
                f"The keyring entry for {stored.thumbprint} is no PFX: {exc}"
            ) from exc
        if certificate is None:
            raise HelperError(f"The keyring entry for {stored.thumbprint} holds no certificate.")
        return certificate.public_bytes(serialization.Encoding.DER)

    @staticmethod
    def delete(stored: StoredCertificate) -> None:
        """Delete the keyring entry, and with it the private key.

        Raises:
            HelperError: If the Secret Service fails to delete it.
        """
        with _keyring_errors():
            stored.source.delete()


@contextlib.contextmanager
def open_keyring() -> Iterator[KeyringEntries]:
    """Open the default keyring collection, unlocking it first when it is locked.

    The ``default`` alias is resolved once, to the collection itself, so the collection
    checked for plain text (:meth:`KeyringEntries.create`) is the one written to.

    Yields:
        The software provider's certificates.

    Raises:
        HelperError: If no Secret Service answers, or the keyring stays locked: the person
            dismissed the unlock prompt or did not answer it within
            ``_UNLOCK_TIMEOUT_SECONDS``.
    """
    with _keyring_errors():
        connection = secretstorage.dbus_init()
    with contextlib.closing(connection):
        with _keyring_errors():
            collection = _resolve_default_collection(connection)
            if collection.is_locked():
                try:
                    dismissed = collection.unlock(timeout=_UNLOCK_TIMEOUT_SECONDS)
                except TimeoutError as exc:
                    raise HelperError(
                        "The keyring is locked, and its unlock prompt was not answered within "
                        f"{_UNLOCK_TIMEOUT_SECONDS:g} seconds."
                    ) from exc
                if dismissed or collection.is_locked():
                    raise HelperError("The keyring is locked, and its unlock prompt was dismissed.")
        # Outside _keyring_errors: the command runs here, and its own file errors are its own.
        yield KeyringEntries(collection)


@contextlib.contextmanager
def _keyring_errors() -> Iterator[None]:
    """Report a failed Secret Service call as a HelperError.

    secretstorage turns only some failures into SecretStorageException. A bus socket that is
    gone or belongs to another user raises OSError. A D-Bus error reply it has no name for,
    such as a keyring denying access, raises jeepney's DBusErrorResponse. Wrap only D-Bus
    calls in it, so an OSError from writing a file is not reported as the keyring's.

    Raises:
        HelperError: If the calls raise any of the three.
    """
    try:
        yield
    except (secretstorage.SecretStorageException, DBusErrorResponse, OSError) as exc:
        raise HelperError(
            f"Cannot reach the keyring (the Secret Service): {exc or type(exc).__name__}"
        ) from exc


def _resolve_default_collection(connection: Any) -> Any:
    """Return the default collection itself, not the alias that points at it.

    ``secretstorage.get_default_collection`` returns the alias's path, which the service
    resolves again at each call, so two calls on it can reach two keyrings. The alias is
    resolved here once (``ReadAlias``), and every call goes to the collection found. With no
    default keyring yet, ``get_default_collection`` creates one, and the alias is resolved
    again. A service that cannot resolve it even then keeps the alias's collection, which
    names no keyring file, so the plain-text check finds nothing to refuse.

    A copy of the token cache's function in src/azure_auth/auth/cache.py.

    Args:
        connection: The open session bus connection.

    Returns:
        The default collection.

    Raises:
        secretstorage.SecretStorageException: If the Secret Service fails to answer.
    """
    try:
        return secretstorage.get_collection_by_alias(connection, "default")
    except secretstorage.ItemNotFoundException:
        created = secretstorage.get_default_collection(connection)
    try:
        return secretstorage.get_collection_by_alias(connection, "default")
    except secretstorage.ItemNotFoundException:
        return created


def _plain_text_keyring_file(collection_path: str) -> Path | None:
    """Return a collection's file if GNOME Keyring keeps it in plain text.

    The collection's object path ends in GNOME Keyring's escaped name for the keyring
    (:func:`_gnome_keyring_name`). The keyring's file is that name with ``.keyring``, in
    GNOME Keyring's folder (:func:`_gnome_keyrings_folder`). A file starting with the
    encrypted file's header is encrypted. Any other file, an empty one included, is plain
    text. GNOME Keyring writes the plain-text format for a keyring whose password is empty
    or that has none (``gkm_secret_collection_save``).

    A best-effort check, which fails open. No file at all is not GNOME Keyring's way of
    keeping it on disk: another provider, such as KWallet or KeePassXC, or GNOME Keyring's
    in-memory ``session`` collection. Those are not refused.

    A copy of the token cache's function in src/azure_auth/auth/cache.py.

    Args:
        collection_path: The collection's own object path.

    Returns:
        The plain-text file, or None when the keyring is encrypted or has no file.

    Raises:
        HelperError: If the file is there but cannot be read.
    """
    name = _gnome_keyring_name(collection_path)
    if name is None:
        return None
    file = _gnome_keyrings_folder() / f"{name}.keyring"
    try:
        with open(file, "rb") as stream:
            header = stream.read(len(_ENCRYPTED_KEYRING_HEADER))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise HelperError(
            f"Cannot tell whether the default keyring stores secrets encrypted: its file "
            f"{file} cannot be read ({exc.strerror or type(exc).__name__})."
        ) from exc
    return None if header == _ENCRYPTED_KEYRING_HEADER else file


def _gnome_keyring_name(collection_path: str) -> str | None:
    """Return GNOME Keyring's name for a keyring, from the collection's object path.

    GNOME Keyring writes the name into the path with each byte that is not an ASCII letter or
    digit as ``_`` and two lowercase hex digits, so ``Default_5fkeyring`` is
    ``Default_keyring``. Reading it back, ``_`` followed by two hex digits is that byte, and
    any other character is itself (``gkd_secret_util_build_path`` and
    ``decode_object_identifier`` in its ``daemon/dbus/gkd-secret-util.c``).

    A copy of the token cache's function in src/azure_auth/auth/cache.py.

    Args:
        collection_path: The collection's object path.

    Returns:
        The name, or None when the path is not a collection's or the name could not be a file
        name.
    """
    if not collection_path.startswith(_COLLECTION_PATH_PREFIX):
        return None
    escaped = collection_path[len(_COLLECTION_PATH_PREFIX) :]
    name = bytearray()
    index = 0
    while index < len(escaped):
        digits = escaped[index + 1 : index + 3]
        if escaped[index] == "_" and len(digits) == 2 and set(digits) <= set(string.hexdigits):
            name.append(int(digits, 16))
            index += 3
        else:
            name += escaped[index].encode("utf-8")
            index += 1
    if not name or b"/" in name or b"\0" in name:
        return None
    return os.fsdecode(bytes(name))


def _gnome_keyrings_folder() -> Path:
    """Return the folder GNOME Keyring keeps its keyring files in.

    ``$XDG_DATA_HOME/keyrings``, with ``~/.local/share`` for an unset or empty
    ``XDG_DATA_HOME``, as GLib's ``g_get_user_data_dir`` gives. GNOME Keyring keeps using the
    old ``~/.gnome2/keyrings`` when that folder is there and the new one is not
    (``gkm_util_locate_keyrings_directory`` in its ``pkcs11/gkm/gkm-util.c``).

    A copy of the token cache's function in src/azure_auth/auth/cache.py.

    Returns:
        The folder, which need not exist.
    """
    home = Path(os.path.expanduser("~"))
    data_home = os.environ.get("XDG_DATA_HOME") or str(home / ".local" / "share")
    folder = Path(data_home) / "keyrings"
    old = home / ".gnome2" / "keyrings"
    if not folder.is_dir() and old.is_dir():
        return old
    return folder


# -------------------------------------------------------------------------------- the store


class Store:
    """Every certificate in one location, from both providers."""

    def __init__(self, tpm: TpmFolder, keyring: KeyringEntries | None, note: str = "") -> None:
        """Gather the providers of a location.

        Args:
            tpm: The TPM provider's folder.
            keyring: The keyring, or None where it is not used or could not be opened.
            note: Why the keyring is missing, when it could not be opened.
        """
        self.tpm = tpm
        self.keyring = keyring
        self.note = note

    def provider_of(self, stored: StoredCertificate) -> TpmFolder | KeyringEntries:
        """Return the provider that keeps a certificate."""
        if stored.provider == "tpm":
            return self.tpm
        return self.keyring_entries()

    def keyring_entries(self) -> KeyringEntries:
        """Return the keyring.

        Raises:
            HelperError: If the location has no keyring, or it could not be opened.
        """
        if self.keyring is None:
            raise HelperError(self.note or "This location keeps no certificate in a keyring.")
        return self.keyring

    def certificates(self, subject: str = "", thumbprint: str = "") -> list[StoredCertificate]:
        """Return the certificates, optionally only those with a subject or a thumbprint.

        Args:
            subject: Only certificates with this subject, compared ignoring case.
            thumbprint: Only the certificate with this thumbprint.

        Returns:
            The certificates, the soonest to expire first.
        """
        found = self.tpm.certificates() + (self.keyring.certificates() if self.keyring else [])
        return sorted(
            (
                stored
                for stored in found
                if (not subject or stored.subject.casefold() == subject.casefold())
                and (not thumbprint or stored.thumbprint == thumbprint)
            ),
            key=lambda stored: stored.not_after,
        )

    def one(self, subject: str = "", thumbprint: str = "") -> StoredCertificate:
        """Return the one certificate with a subject or a thumbprint.

        Raises:
            HelperError: If no certificate matches, or more than one does; then the error
                lists their thumbprints, so one can be given with --thumbprint.
        """
        matched = self.certificates(subject, thumbprint)
        wanted = f"thumbprint {thumbprint}" if thumbprint else f"subject '{subject}'"
        if not matched:
            unread = f" {self.note}" if self.note else ""
            raise HelperError(f"No certificate has {wanted}.{unread}")
        if len(matched) > 1:
            lines = "\n".join(
                f"  {stored.thumbprint}  {stored.provider:<8}  expires {stored.not_after:%Y-%m-%d}"
                for stored in matched
            )
            raise HelperError(
                f"{len(matched)} certificates have {wanted}. Choose one with --thumbprint:\n{lines}"
            )
        return matched[0]


@contextlib.contextmanager
def open_store(location: str, *, need_keyring: bool) -> Iterator[Store]:
    """Open the certificates of a location.

    The keyring is part of the current user's location only. When it cannot be opened and
    the command does not need it, the store goes on without it and says so on stderr.

    Args:
        location: ``current-user`` or ``local-machine``.
        need_keyring: Whether a failure to open the keyring is an error.

    Yields:
        The store.
    """
    tpm = TpmFolder(tpm_folder(location))
    if location == "local-machine":
        yield Store(tpm, None)
        return
    with contextlib.ExitStack() as stack:
        try:
            keyring = stack.enter_context(open_keyring())
        except HelperError as exc:
            if need_keyring:
                raise
            note = f"The keyring was not read: {exc}"
            print(f"warning: {note}", file=sys.stderr)
            yield Store(tpm, None, note)
        else:
            yield Store(tpm, keyring)


# ---------------------------------------------------------------------------------- output


def _stdin_is_terminal() -> bool:
    """Return whether somebody can answer a question on stdin."""
    return sys.stdin.isatty()


def confirm(question: str) -> bool:
    """Ask a yes-or-no question on the terminal.

    Args:
        question: The question, without the [y/N].

    Returns:
        Whether the answer was yes.

    Raises:
        HelperError: If there is no terminal to ask on.
    """
    if not _stdin_is_terminal():
        raise HelperError(f"{question}? Nobody can answer here: pass --yes to go ahead.")
    return input(f"{question}? [y/N] ").strip().lower() in ("y", "yes")


def print_certificates(infos: Sequence[dict[str, str]], as_json: bool, one: bool) -> None:
    """Print certificates as a table, or as JSON.

    Args:
        infos: What to print for each certificate.
        as_json: Print JSON instead of a table.
        one: Print a single object, not a list, as new and export do.
    """
    if as_json:
        print(json.dumps(infos[0] if one else list(infos), indent=2))
        return
    if not infos:
        return
    columns = list(infos[0])
    widths = [max(len(column), *(len(info[column]) for info in infos)) for column in columns]
    rows = [columns, ["-" * width for width in widths]]
    rows += [[info[column] for column in columns] for info in infos]
    for row in rows:
        cells = (cell.ljust(width) for cell, width in zip(row, widths, strict=True))
        print("  ".join(cells).rstrip())


# -------------------------------------------------------------------------------- commands


def _parser() -> argparse.ArgumentParser:
    # --help prints the whole docstring.
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--version", action="version", version=SCRIPT_VERSION)
    commands = parser.add_subparsers(dest="command", metavar="{new,list,export,remove}")

    def location(command: argparse.ArgumentParser) -> None:
        command.add_argument(
            "--location", choices=("current-user", "local-machine"), default="current-user"
        )

    def export_path(command: argparse.ArgumentParser) -> None:
        command.add_argument("--export-path", "--path", dest="export_path")

    def one_certificate(command: argparse.ArgumentParser) -> None:
        chosen = command.add_mutually_exclusive_group(required=True)
        chosen.add_argument("--subject")
        chosen.add_argument("--thumbprint")

    new = commands.add_parser("new", help="create a certificate")
    new.add_argument("--subject", required=True)
    export_path(new)
    new.add_argument("--provider", choices=("tpm", "software"), default="tpm")
    new.add_argument("--key-length", type=int, choices=(2048, 3072, 4096), default=2048)
    new.add_argument("--valid-years", type=int, choices=range(1, 11), default=2, metavar="1-10")
    location(new)
    new.add_argument("--json", action="store_true")

    listing = commands.add_parser("list", help="list certificates (the default)")
    listing.add_argument("--subject")
    listing.add_argument("--thumbprint")
    location(listing)
    listing.add_argument("--json", action="store_true")

    export = commands.add_parser("export", help="write a public certificate")
    one_certificate(export)
    export_path(export)
    location(export)
    export.add_argument("--json", action="store_true")

    remove = commands.add_parser("remove", help="delete a certificate and its private key")
    one_certificate(remove)
    location(remove)
    remove.add_argument("--yes", action="store_true", help="delete without asking")
    return parser


def _new(args: argparse.Namespace, subject: str) -> None:
    if args.provider == "software" and args.location == "local-machine":
        raise HelperError(
            "--provider software keeps the key in the keyring, which needs a signed-in user: "
            "use it with --location current-user, or use --provider tpm."
        )
    with open_store(args.location, need_keyring=args.provider == "software") as store:
        if store.certificates(subject):
            raise HelperError(
                f"A certificate already has subject '{subject}'. Remove it with remove, or "
                "choose another subject."
            )
        # The .cer file is checked before the certificate is created, so that a bad path
        # fails without leaving a certificate behind.
        cer_file = resolve_cer_path(args.export_path, cer_file_name(subject, subject))
        provider: TpmFolder | KeyringEntries
        if args.provider == "tpm":
            check_tpm()
            provider = store.tpm
        else:
            provider = store.keyring_entries()
        stored = provider.create(subject, args.key_length, args.valid_years)
        with cer_file.open("xb") as file:
            file.write(provider.public_certificate(stored))
    if stored.provider == "tpm":
        key_file = Path(stored.source).with_suffix(".key")
        kept = f"with its private key in the TPM (key file {key_file})"
        sign_in = f"the key file and the certificate {stored.source}"
    else:
        kept = "with its private key in the keyring"
        sign_in = (
            f"the PFX in the keyring: service '{KEYRING_SERVICE}', username "
            f"'{stored.thumbprint}' (base64, no password)"
        )
    print(f"Created '{stored.subject}', {kept}.", file=sys.stderr)
    print(
        f"Next: upload {cer_file} to the app registration, under Certificates & secrets > "
        f"Certificates. Then sign in with {sign_in}.",
        file=sys.stderr,
    )
    print_certificates([stored.info(cer_file)], args.json, one=True)


def _export(args: argparse.Namespace, subject: str, thumbprint: str) -> None:
    with open_store(args.location, need_keyring=False) as store:
        stored = store.one(subject, thumbprint)
        cer_file = resolve_cer_path(
            args.export_path, cer_file_name(stored.subject, stored.thumbprint)
        )
        public = store.provider_of(stored).public_certificate(stored)
        with cer_file.open("xb") as file:
            file.write(public)
    print_certificates([stored.info(cer_file)], args.json, one=True)


def _remove(args: argparse.Namespace, subject: str, thumbprint: str) -> None:
    with open_store(args.location, need_keyring=False) as store:
        stored = store.one(subject, thumbprint)
        target = f"'{stored.subject}' ({stored.thumbprint}, {stored.provider})"
        if not args.yes and not confirm(f"Delete {target} and its private key"):
            return
        store.provider_of(stored).delete(stored)
    print(
        f"Removed {target} and its private key. Also delete the certificate from each app "
        "registration it was uploaded to.",
        file=sys.stderr,
    )


def _list(args: argparse.Namespace, subject: str, thumbprint: str) -> None:
    with open_store(args.location, need_keyring=False) as store:
        listed = [stored.info() for stored in store.certificates(subject, thumbprint)]
    print_certificates(listed, args.json, one=False)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the script.

    Args:
        argv: The arguments, without the program name. Default: the command line's.

    Returns:
        The exit code: 0 done, 1 failed. Bad arguments exit with 2.
    """
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command is None:  # nothing but the command can be given, so this is a bare run
        args = parser.parse_args(["list"])
    try:
        if not _LINUX:
            raise HelperError("This script needs Linux. On Windows, use TPMEntraCertificate.ps1.")
        subject = to_subject(args.subject) if args.subject else ""
        given_thumbprint = getattr(args, "thumbprint", None)  # new takes none
        thumbprint = to_thumbprint(given_thumbprint) if given_thumbprint else ""
        if args.command == "new":
            _new(args, subject)
        elif args.command == "export":
            _export(args, subject, thumbprint)
        elif args.command == "remove":
            _remove(args, subject, thumbprint)
        else:
            _list(args, subject, thumbprint)
    except (HelperError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
