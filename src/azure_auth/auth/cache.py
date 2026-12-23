"""Token cache construction.

Two caches exist: an in-memory cache that dies with the process, and an encrypted cache on
disk. There is deliberately no unencrypted disk cache. When the platform cannot encrypt,
asking for a disk cache raises instead of quietly doing something weaker.

Where the disk cache keeps its tokens depends on the platform. On Windows they are in the cache
file, encrypted with DPAPI. On macOS they are in the Keychain, through msal-extensions. On Linux
they are in the Secret Service keyring (GNOME Keyring, KWallet), through ``secretstorage``,
which the ``disk-cache`` extra installs (:class:`_SecretServicePersistence`). On macOS and Linux
the cache file holds no token.

Every context in a process that names the same disk cache file gets the same cache object
(:class:`DiskTokenCache`), and its threads take turns at it. It keeps its changes in memory
and writes the file when asked (:meth:`DiskTokenCache.flush`, which
``AuthContext.flush_cache()`` calls) and when the process exits. On Windows, where the file
holds the tokens, each write builds the new file beside the old one and renames it into
place, so a process stopped mid-write leaves the old file whole.

A reminder, on Windows only: a shortcut put where a person will see it, opening the folder that
holds the cache (``AuthContext(cache_reminder=)``), so a sign-in on disk is not forgotten.
Elsewhere the folder holds no token. :func:`delete_cache` deletes the tokens and the file, on
Windows and Linux. On macOS the tokens are in the Keychain, which it does not reach.
"""

from __future__ import annotations

import atexit
import contextlib
import json
import logging
import os
import string
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import msal
import msal_extensions
import platformdirs
from msal_extensions.persistence import PersistenceDecryptionError

from azure_auth.auth.errors import CacheEncryptionUnavailable, CacheFileEmpty, KeyringLocked

if TYPE_CHECKING:
    from types import ModuleType

    from secretstorage import Collection

logger = logging.getLogger(__name__)

CacheKind = Literal["memory", "disk"]

_APP_NAME = "azure-auth"
_CACHE_FILE_NAME = "msal_token_cache.bin"
# msal-extensions' name for the lock file, so anything of its own on the same cache file waits
# on the same lock.
_LOCK_SUFFIX = ".lockfile"
# The new file is built here, beside the cache file, then renamed over it.
_TEMP_SUFFIX = ".tmp"
# On Windows, a process reading the cache file denies a rename or a delete for the
# milliseconds its read takes: try for about a second.
_IN_USE_ATTEMPTS = 20
_IN_USE_WAIT = 0.05
# The reminder's file name, when the reminder is given as a folder.
_REMINDER_NAME = "AZURE-AUTH_MSAL_CACHE_DELETEME.url"
# The reminder is for Windows only, and delete_cache() for Windows and Linux. On Linux the disk
# cache keeps its tokens in the Secret Service keyring. Constants, not sys.platform tests, so
# tests can change them, and mypy checks every branch on every platform.
_WINDOWS = os.name == "nt"
_LINUX = sys.platform.startswith("linux")
# How long the keyring's unlock prompt waits for the person, as a browser sign-in does.
_UNLOCK_TIMEOUT_SECONDS = 120.0
# The Linux cache file holds only a random marker, replaced at each write. Read no more of it.
_MARKER_BYTES = 64
# GNOME Keyring's files, as its source keeps them. An encrypted keyring's file starts with this
# header (pkcs11/secret-store/gkm-secret-binary.c). A keyring with no password is kept instead
# as a plain-text GLib key file, starting "[keyring]", with every secret in it unencrypted.
# scripts/tpm_entra_certificate.py has a copy of this check and of the functions it uses: the
# script does not import the package, so a change to one belongs in the other.
_ENCRYPTED_KEYRING_HEADER = b"GnomeKeyring\n\r\0\n"
# A collection's object path is this, then its escaped name (daemon/dbus/gkd-secret-util.c).
_COLLECTION_PATH_PREFIX = "/org/freedesktop/secrets/collection/"

# The disk caches this process has opened, by the file's full path, so every context naming
# a file shares one copy of it in memory.
_disk_caches: dict[str, DiskTokenCache] = {}
_disk_caches_guard = threading.Lock()


# msal-extensions ships no types, so mypy sees its class as Any.
class _AtomicDpapiPersistence(msal_extensions.FilePersistenceWithDataProtection):  # type: ignore[misc]
    """msal-extensions' DPAPI-encrypted file, built whole beside the old one and renamed over it.

    msal-extensions empties the cache file and then fills it, so a process stopped between the
    two leaves an empty file that no later process can decrypt (seen 2026-10-22, after a GDAP
    run: a 5 MB cache left at 0 bytes). Here the new content is written to a file beside it
    first. The rename is one step, so the cache file is always a whole one, old or new.
    """

    def save(self, content: str) -> None:
        """Encrypt and write the content to a file beside the cache file, then rename it over.

        Args:
            content: The serialized cache.
        """
        location = self.get_location()
        temp = location + _TEMP_SUFFIX
        msal_extensions.FilePersistenceWithDataProtection(temp).save(content)
        _replace(temp, location)


class _SecretServicePersistence:
    """Linux: the serialized cache as one item in the Secret Service keyring.

    The keyring daemon (GNOME Keyring, or KWallet) encrypts the items it stores on disk, and
    unlocks them when the person logs in to the desktop. The item is found by its attributes:
    this package's name and the cache file's full path, so each cache file has an item of its
    own. ``secretstorage`` talks to the daemon over the session bus; it is pure Python, so the
    ``disk-cache`` extra installs no system package.

    The cache file holds no token. Each write replaces it with a new random marker, so another
    process sees the write: :class:`DiskTokenCache` compares the file's modification time, size
    and marker. The size never changes, and two writes in one tick of the file system's clock
    leave the same modification time, so without the marker such a write would go unseen.

    Each call opens its own connection to the session bus and closes it again, so a keyring
    daemon restarted while the process runs is found again. Each call also checks that the
    keyring is unlocked: it can be locked while the process runs.

    Not every keyring encrypts. GNOME Keyring keeps a keyring whose password is empty, or that
    has none, as a plain-text file, and the default keyring can be one. Each call resolves the
    ``default`` alias once, to the collection itself, checks that collection's file, and then
    uses that same collection, so the alias moving during the call, or during the unlock
    prompt, cannot send the tokens to a keyring that was not checked. A collection in plain
    text is refused (:func:`_plain_text_keyring_file`). Each call checks again: the default
    can be changed while the process runs. Deleting is not refused for this: it only takes
    tokens out (:meth:`delete_secret`).

    The check is best effort, and fails open. A keyring with no file of GNOME Keyring's, such
    as one of KWallet or KeePassXC, or GNOME Keyring's in-memory ``session`` collection, is
    used as before. The file is looked for with this process's ``HOME`` and
    ``XDG_DATA_HOME``: when they differ from the daemon's, as in a Flatpak terminal, no file
    is found and the keyring is used unchecked. And a keyring created while a file of its name
    is there but failed to load is kept in ``<name>_1.keyring`` until the daemon restarts,
    and until then the check reads the stale ``<name>.keyring``.

    The serialized cache is saved as one line of compact JSON, never MSAL's indented layout.
    GNOME Keyring's plain-text format writes a secret without escaping its line breaks, so a
    multi-line secret, should one reach such a file through the limits above, leaves the whole
    file unreadable to the daemon, and every secret in it with it. One line keeps the file
    readable; it does not make the format a safe store, whose secrets are unencrypted and read
    back with GLib's unescaping. Released versions wrote through msal-extensions and
    libsecret, an item this class does not read; items an unreleased build of this class
    wrote over many lines are still read, since MSAL reads either layout.

    Attributes:
        unlock_prompt: When the keyring is locked, True shows the desktop's unlock prompt, and
            False raises :class:`KeyringLocked` at once.
    """

    def __init__(self, location: str, unlock_prompt: bool, refuse_plain_text: bool = True) -> None:
        """Find the keyring, unlocking it if it is locked.

        Args:
            location: The cache file's full path.
            unlock_prompt: What to do when the keyring is locked (:attr:`unlock_prompt`).
            refuse_plain_text: Refuse a plain-text default keyring when opening. False to
                open it for deleting, which a plain-text keyring does not stop. Every later
                read and write checks again either way.

        Raises:
            CacheEncryptionUnavailable: If ``secretstorage`` is not installed, no Secret
                Service answers on the session bus, or the default keyring keeps its secrets
                in plain text.
            KeyringLocked: If the keyring is locked and stays locked.
        """
        self._location = location
        self.unlock_prompt = unlock_prompt
        self._attributes = {"application": _APP_NAME, "cache_file": location}
        self._label = f"azure-auth token cache ({location})"
        # Whether the last check of the default keyring passed (is_encrypted).
        self._encrypted = False
        # Fail here, when the cache is opened, rather than at the first token.
        with self._collection(refuse_plain_text):
            pass

    @property
    def is_encrypted(self) -> bool:
        """Whether the last check of the default keyring passed.

        False before any check, as when the cache was opened only to be deleted, and after a
        check that did not pass: one that found the keyring in plain text, or one stopped by
        an error from the Secret Service or from reading the keyring's file. True after a
        check that passed, within the limits of a best-effort check (see the class).
        """
        return self._encrypted

    def get_location(self) -> str:
        """Return the cache file's full path."""
        return self._location

    def load(self) -> str | None:
        """Read the serialized cache from the keyring.

        Returns:
            The serialized cache, or None when the keyring has no item for this file, such as
            when a person deleted it in the keyring's own tool.

        Raises:
            CacheEncryptionUnavailable: If the keyring cannot be reached.
            KeyringLocked: If the keyring is locked and stays locked.
        """
        with self._collection() as collection:
            for item in collection.search_items(self._attributes):
                # Typed here: where secretstorage is not installed, mypy sees the item as Any.
                secret: bytes = item.get_secret()
                return secret.decode("utf-8")
        return None

    def save(self, content: str) -> None:
        """Write the serialized cache to the keyring, then a new marker to the cache file.

        The cache is written as one line of compact JSON, whatever ``content``'s layout, so it
        cannot break a plain-text GNOME keyring's file should it reach one (see the class).
        ``json.dumps`` escapes every control character and, with its default ``ensure_ascii``,
        every character outside ASCII, so the line holds printable ASCII only.

        Args:
            content: The serialized cache, MSAL's JSON.

        Raises:
            CacheEncryptionUnavailable: If the keyring cannot be reached, or the default
                keyring keeps its secrets in plain text.
            KeyringLocked: If the keyring is locked and stays locked.
        """
        line = json.dumps(json.loads(content), separators=(",", ":"))
        with self._collection() as collection:
            collection.create_item(
                self._label, self._attributes, line.encode("utf-8"), replace=True
            )
        temp = self._location + _TEMP_SUFFIX
        Path(temp).write_text(uuid.uuid4().hex, encoding="ascii")
        _replace(temp, self._location)

    def delete_secret(self) -> None:
        """Delete this file's item from the keyring, if it is there.

        Not refused when the default keyring is in plain text: deleting only takes the tokens
        out of it, and writes nothing.

        Raises:
            CacheEncryptionUnavailable: If the keyring cannot be reached.
            KeyringLocked: If the keyring is locked and stays locked.
        """
        with self._collection(refuse_plain_text=False) as collection:
            for item in list(collection.search_items(self._attributes)):
                item.delete()

    @contextlib.contextmanager
    def _collection(self, refuse_plain_text: bool = True) -> Iterator[Collection]:
        """Connect to the keyring's default collection, checked and unlocked, for one call.

        Args:
            refuse_plain_text: Refuse a default keyring kept in plain text. False only for
                deleting.

        Yields:
            The default collection itself, usually the login keyring: the one checked, not
            the alias, which could point elsewhere by the time it is used.

        Raises:
            CacheEncryptionUnavailable: If ``secretstorage`` is not installed, the keyring
                cannot be reached, or the default keyring keeps its secrets in plain text.
            KeyringLocked: If the keyring is locked and stays locked.
        """
        try:
            import secretstorage
            from jeepney.wrappers import DBusErrorResponse
        except ImportError as exc:
            raise CacheEncryptionUnavailable(
                "cache='disk' on Linux needs the disk-cache extra, which keeps the tokens in "
                "the desktop's keyring: install azure-auth[disk-cache]. "
                "Use cache='memory' instead."
            ) from exc
        # secretstorage turns only some failures into SecretStorageException. A bus socket that
        # is gone or belongs to another user raises OSError, and a D-Bus error reply it has no
        # name for, such as a keyring denying access, raises jeepney's DBusErrorResponse. Only
        # D-Bus calls run in the callers' blocks, so these come from the keyring. The unlock
        # prompt's TimeoutError, an OSError, is KeyringLocked before it gets here.
        try:
            with contextlib.closing(secretstorage.dbus_init()) as connection:
                collection = _resolve_default_collection(secretstorage, connection)
                # Before the unlock prompt: a keyring that would be refused is not unlocked.
                if refuse_plain_text:
                    self._refuse_plain_text(collection.collection_path)
                if collection.is_locked():
                    self._unlock(collection)
                yield collection
        except secretstorage.LockedException as exc:
            # Locked between the check and the call.
            raise KeyringLocked(
                f"The keyring holding the token cache {self._location} was locked while it "
                "was being used."
            ) from exc
        except (secretstorage.SecretStorageException, DBusErrorResponse, OSError) as exc:
            raise CacheEncryptionUnavailable(
                f"Cannot use the keyring for the token cache {self._location}: "
                f"{exc or type(exc).__name__}. Use cache='memory' instead."
            ) from exc

    def _refuse_plain_text(self, collection_path: str) -> None:
        """Raise if the collection is a GNOME keyring kept in plain text on disk.

        Sets :attr:`is_encrypted` to whether the check passed.

        Args:
            collection_path: The default collection's own object path.

        Raises:
            CacheEncryptionUnavailable: If the collection's file is in plain text, or cannot
                be read to tell.
        """
        self._encrypted = False
        file = _plain_text_keyring_file(collection_path)
        if file is not None:
            raise CacheEncryptionUnavailable(
                f"The default keyring stores secrets unencrypted on disk ({file}), so the "
                f"token cache {self._location} is not kept there. Give the keyring a password, "
                "for example in Passwords and Keys (Seahorse), or make an encrypted keyring "
                "the default. Or use cache='memory' instead."
            )
        self._encrypted = True

    def _unlock(self, collection: Collection) -> None:
        """Unlock the locked keyring through the desktop's prompt, if allowed to.

        Args:
            collection: The locked default collection.

        Raises:
            KeyringLocked: If ``unlock_prompt`` is False, or the person dismissed the prompt
                or did not answer it within ``_UNLOCK_TIMEOUT_SECONDS``.
        """
        if not self.unlock_prompt:
            raise KeyringLocked(
                f"The keyring holding the token cache {self._location} is locked, and "
                "keyring_unlock_prompt=False, so no unlock prompt was shown."
            )
        try:
            dismissed = collection.unlock(timeout=_UNLOCK_TIMEOUT_SECONDS)
        except TimeoutError as exc:
            raise KeyringLocked(
                f"The keyring's unlock prompt was not answered within "
                f"{_UNLOCK_TIMEOUT_SECONDS:g} seconds, so the token cache {self._location} "
                "cannot be used."
            ) from exc
        if dismissed:
            raise KeyringLocked(
                f"The keyring's unlock prompt was dismissed, so the token cache "
                f"{self._location} cannot be used."
            )


def _resolve_default_collection(secretstorage: ModuleType, connection: Any) -> Collection:
    """Return the default collection itself, not the alias that points at it.

    ``secretstorage.get_default_collection`` returns the alias's path, which the service
    resolves again at each call, so two calls on it can reach two keyrings. The alias is
    resolved here once (``ReadAlias``), and every call of one use goes to the collection
    found. With no default keyring yet, ``get_default_collection`` creates one, and the alias
    is resolved again. A service that cannot resolve it even then keeps the alias's
    collection, which names no keyring file, so the check finds nothing to refuse.

    Args:
        secretstorage: The ``secretstorage`` module.
        connection: The open session bus connection.

    Returns:
        The default collection.

    Raises:
        secretstorage.SecretStorageException: If the Secret Service fails to answer.
    """
    try:
        collection: Collection = secretstorage.get_collection_by_alias(connection, "default")
        return collection
    except secretstorage.ItemNotFoundException:
        created: Collection = secretstorage.get_default_collection(connection)
    try:
        resolved: Collection = secretstorage.get_collection_by_alias(connection, "default")
    except secretstorage.ItemNotFoundException:
        return created
    return resolved


def _plain_text_keyring_file(collection_path: str) -> Path | None:
    """Return a collection's file if GNOME Keyring keeps it in plain text.

    The collection's object path ends in GNOME Keyring's escaped name for the keyring
    (:func:`_gnome_keyring_name`). The keyring's file is that name with ``.keyring``, in
    GNOME Keyring's folder (:func:`_gnome_keyrings_folder`). A file starting with the
    encrypted file's header is encrypted; any other file, an empty one included, is plain
    text. GNOME Keyring writes the plain-text format for a keyring whose password is empty
    or that has none (``gkm_secret_collection_save``).

    A best-effort check, which fails open. No file at all is not GNOME Keyring's way of keeping
    it on disk: another provider, such as KWallet or KeePassXC, or GNOME Keyring's in-memory
    ``session`` collection. Those are not refused. The folder is found from this process's
    environment, so a process whose ``HOME`` or ``XDG_DATA_HOME`` differs from the daemon's,
    such as one in a Flatpak sandbox, finds no file and is not refused either. A keyring
    created while a file of its name was there but failed to load is written to
    ``<name>_1.keyring`` until the daemon restarts, and until then the stale
    ``<name>.keyring`` is the one read (``identifier_to_new_filename``).

    Args:
        collection_path: The collection's own object path.

    Returns:
        The plain-text file, or None when the keyring is encrypted or has no file.

    Raises:
        CacheEncryptionUnavailable: If the file is there but cannot be read.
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
        raise CacheEncryptionUnavailable(
            f"Cannot tell whether the default keyring stores secrets encrypted: its file "
            f"{file} cannot be read ({exc.strerror or type(exc).__name__}). "
            "Use cache='memory' instead."
        ) from exc
    return None if header == _ENCRYPTED_KEYRING_HEADER else file


def _gnome_keyring_name(collection_path: str) -> str | None:
    """Return GNOME Keyring's name for a keyring, from the collection's object path.

    GNOME Keyring writes the name into the path with each byte that is not an ASCII letter or
    digit as ``_`` and two lowercase hex digits, so ``Default_5fkeyring`` is
    ``Default_keyring``. Reading it back, ``_`` followed by two hex digits is that byte, and
    any other character is itself (``gkd_secret_util_build_path`` and
    ``decode_object_identifier`` in its ``daemon/dbus/gkd-secret-util.c``).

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


def _while_in_use(action: Callable[[], None]) -> None:
    """Run a file operation, trying again while another process briefly holds the file.

    On Windows, a file another process has open cannot be renamed over or deleted, and a
    process reading the cache holds the file open for the milliseconds the read takes.

    Args:
        action: The operation, raising ``PermissionError`` while the file is in use.

    Raises:
        PermissionError: If the file stayed in use for about a second.
    """
    for attempt in range(1, _IN_USE_ATTEMPTS + 1):
        try:
            action()
            return
        except PermissionError:
            if attempt == _IN_USE_ATTEMPTS:
                raise
            time.sleep(_IN_USE_WAIT)


def _replace(source: str, target: str) -> None:
    """Rename a file over another, waiting out a reader that briefly denies it.

    Args:
        source: The file to rename.
        target: The file to replace.

    Raises:
        PermissionError: If the target stayed in use for about a second.
    """
    _while_in_use(lambda: os.replace(source, target))


def _delete(path: str) -> None:
    """Delete a file, if it is there, waiting out a reader that briefly denies it.

    Args:
        path: The file to delete.

    Raises:
        PermissionError: If the file stayed in use for about a second.
    """

    def remove() -> None:
        with contextlib.suppress(FileNotFoundError):
            os.remove(path)

    _while_in_use(remove)


# msal ships no types either.
class DiskTokenCache(msal.SerializableTokenCache):  # type: ignore[misc]
    """The encrypted disk cache: changed in memory, written to its file by :meth:`flush`.

    Writing the file means encrypting and writing all of it, and MSAL changes the cache several
    times for every token it gets: the token, the refresh token, the ID token, the account and
    the application's metadata are each a change, and it drops expired tokens as it searches.
    msal-extensions' ``PersistedTokenCache`` writes the file on each change, which in a run
    across hundreds of tenants means thousands of writes of a file several megabytes large.
    This cache applies each change in memory and remembers it; :meth:`flush` writes the file
    once for all of them. ``AuthContext.flush_cache()`` calls it, and so does the process's
    exit, for every cache :func:`build_cache` opened. A process killed outright writes nothing
    more; the tokens it got are gotten again next time, from the sign-in the file holds.

    Other processes may write the file between flushes. Before each search, and before each
    flush, the file is read again if it has changed, and this process's unwritten changes are
    applied on top, so it keeps seeing its own tokens and a flush drops nobody's. A flush holds
    msal-extensions' file lock from that read to its write, so two processes flushing at once
    take turns.

    Threads: every read and write first takes msal's own lock around the in-memory copy, which
    waits as long as it takes, so the file lock only ever stands between processes. It has to
    be msal's lock: msal holds it while adding a token, which calls :meth:`modify`, so a lock
    taken in the other order could deadlock.
    """

    def __init__(self, persistence: Any) -> None:
        """Wrap the encrypted file.

        Args:
            persistence: The msal-extensions persistence object keeping the file.
        """
        super().__init__()
        self._persistence = persistence
        self._lock_location = persistence.get_location() + _LOCK_SUFFIX
        # On Linux the file holds a marker each write replaces, part of the file's stamp.
        self._marked = isinstance(persistence, _SecretServicePersistence)
        # The file as this object last read or wrote it (:func:`_stamp`), to notice another
        # process's write.
        self._file_stamp: tuple[int, int, bytes] | None = None
        # The changes applied in memory and not yet written, in order: modify()'s arguments.
        self._pending: list[tuple[str, dict[str, Any], dict[str, Any] | None]] = []

    @property
    def path(self) -> str:
        """The cache file."""
        return str(self._persistence.get_location())

    @property
    def keyring_unlock_prompt(self) -> bool | None:
        """On Linux, whether a locked keyring shows the unlock prompt; elsewhere None."""
        if isinstance(self._persistence, _SecretServicePersistence):
            return self._persistence.unlock_prompt
        return None

    def modify(
        self,
        credential_type: str,
        old_entry: dict[str, Any],
        new_key_value_pairs: dict[str, Any] | None = None,
    ) -> None:
        """Change one entry in memory, for the next :meth:`flush` to write.

        Args:
            credential_type: The kind of entry, an ``msal.TokenCache.CredentialType``.
            old_entry: The entry to change.
            new_key_value_pairs: The fields to change, or None to delete the entry.
        """
        with self._lock:
            super().modify(credential_type, old_entry, new_key_value_pairs)
            self._pending.append((credential_type, old_entry, new_key_value_pairs))

    def search(self, credential_type: str, **kwargs: Any) -> Any:
        """Reread the file if another process changed it, then search.

        Args:
            credential_type: The kind of entry, an ``msal.TokenCache.CredentialType``.
            **kwargs: Passed on to ``msal.TokenCache.search``.

        Returns:
            msal's generator of matching entries, which takes the lock again as it runs.

        Raises:
            CacheFileEmpty: If the file is there but empty.
        """
        with self._lock:
            self._reload_if_changed()
            return super().search(credential_type, **kwargs)

    def flush(self) -> None:
        """Write the unwritten changes to the file; nothing when there are none.

        Raises:
            CacheFileEmpty: If the file is there but empty.
            OSError: If the file could not be written. The changes stay for the next flush.
        """
        with self._lock:
            if not self._pending:
                return
            with msal_extensions.CrossPlatLock(self._lock_location):
                self._reload_if_changed()
                self._persistence.save(self.serialize())
                self._file_stamp = _stamp(self.path, self._marked)
            self._pending.clear()

    def delete(self) -> None:
        """Delete the file and every token this object holds, written or not.

        On Windows the file is first overwritten with an empty cache, so it holds no token
        even should the delete then fail. On Linux the file holds no token, and the keyring
        item is deleted instead, before the file, with nothing written to the keyring: a
        plain-text default keyring does not stop it. Then the file is deleted with the
        temporary file a stopped write may have left beside it. The copy in memory and the
        unwritten changes go too, so no later flush, the one at exit included, writes the old
        tokens back. The object stays the cache of every context holding it: tokens they get
        afterwards are written as usual.

        Takes msal's lock, then the file lock, in the order :meth:`flush` does, so the two
        cannot deadlock.

        Raises:
            OSError: If the file could not be overwritten or deleted.
            CacheEncryptionUnavailable: On Linux, if the keyring cannot be reached.
            KeyringLocked: On Linux, if the keyring is locked and stays locked.
        """
        with self._lock:
            with msal_extensions.CrossPlatLock(self._lock_location):
                if isinstance(self._persistence, _SecretServicePersistence):
                    self._persistence.delete_secret()
                elif os.path.exists(self.path):
                    self._persistence.save(msal.SerializableTokenCache().serialize())
                for leftover in (self.path, self.path + _TEMP_SUFFIX):
                    _delete(leftover)
            self.deserialize(None)
            self._pending.clear()
            self._file_stamp = None

    def _reload_if_changed(self) -> None:
        """Reread the file if it changed since last read or written, keeping unwritten changes.

        Raises:
            CacheFileEmpty: If the file is there but empty, chained from msal-extensions' own
                error, which says only that decryption failed (``WinError 87``).
            PersistenceDecryptionError: msal-extensions' own, for any other file that cannot be
                decrypted, such as one encrypted under another Windows account.
        """
        stamp = _stamp(self.path, self._marked)
        if stamp is None or stamp == self._file_stamp:
            return  # No file yet, which the first flush creates, or the file as last seen.
        try:
            state = self._persistence.load()
        except PersistenceDecryptionError as exc:
            if stamp[1] == 0:
                raise CacheFileEmpty(
                    f"The token cache file {self.path} is empty (0 bytes), so it cannot be "
                    "decrypted. A process stopped while writing it can leave it so. Delete the "
                    "file and sign in again.",
                    path=self.path,
                ) from exc
            raise
        self.deserialize(state)
        self._file_stamp = stamp
        for change in self._pending:
            super().modify(*change)


def _stamp(path: str, marked: bool = False) -> tuple[int, int, bytes] | None:
    """Describe a file as last written: its modification time, size and, on Linux, marker.

    Two writes within one tick of the file system's clock, about 15 ms on Windows, get the same
    modification time; the size tells them apart when a token was added or dropped. On Linux
    the file holds no token and its size never changes, so the random marker each write puts
    in it tells the writes apart (:class:`_SecretServicePersistence`).

    Args:
        path: The file.
        marked: Read the file's marker, the Linux cache file's only content.

    Returns:
        The modification time in nanoseconds, the size in bytes and the marker (empty when not
        ``marked``), or None for no file.
    """
    try:
        status = os.stat(path)
        marker = b""
        if marked:
            with open(path, "rb") as file:
                marker = file.read(_MARKER_BYTES)
    except OSError:
        return None
    return (status.st_mtime_ns, status.st_size, marker)


def _flush_open_caches() -> None:
    """Write every open disk cache's unwritten changes, as the process exits.

    A failure is logged, not raised: nothing can retry at exit, and the tokens are gotten again
    next time.
    """
    for cache in list(_disk_caches.values()):
        try:
            cache.flush()
        except Exception as exc:
            logger.warning("Could not write the token cache %s at exit: %s", cache.path, exc)


atexit.register(_flush_open_caches)


def default_cache_path() -> Path:
    """Return the default location of the encrypted disk cache.

    Returns:
        A file path under the per-user cache directory of this platform.
    """
    return Path(platformdirs.user_cache_dir(_APP_NAME, appauthor=False)) / _CACHE_FILE_NAME


def build_cache(
    kind: CacheKind,
    cache_path: str | Path | None = None,
    cache_reminder: str | Path | None = None,
    keyring_unlock_prompt: bool = True,
) -> Any:
    """Create the MSAL token cache for an :class:`~azure_auth.AuthContext`.

    Args:
        kind: ``memory`` for a process-local cache, ``disk`` for an encrypted file.
        cache_path: File to use for the disk cache, with ``~`` expanded. Defaults to
            :func:`default_cache_path`.
        cache_reminder: Windows only, with ``disk``: where to put a shortcut opening the
            folder that holds the cache file. A path ending in ``.url`` is the shortcut's file;
            any other path is a folder, and the shortcut goes in it as
            ``AZURE-AUTH_MSAL_CACHE_DELETEME.url``. ``~`` is expanded, missing folders are
            created, and a file already there is replaced. Placed after the cache is opened,
            so a cache that cannot be opened leaves no shortcut to nothing.
        keyring_unlock_prompt: Linux only, with ``disk``: when the keyring holding the tokens
            is locked, True shows the desktop's unlock prompt, and False raises
            :class:`KeyringLocked`. Checked when the cache is opened and at each read and write
            of the keyring. Ignored elsewhere.

    Returns:
        An ``msal.TokenCache`` (or subclass) instance. A memory cache is new on every call; a
        disk cache (:class:`DiskTokenCache`) is the same object on every call in this process
        that names the same file.

    Raises:
        CacheEncryptionUnavailable: If ``kind`` is ``disk`` and the platform cannot encrypt
            the file: on Linux, without the ``disk-cache`` extra or a keyring.
        KeyringLocked: On Linux, if the keyring is locked and stays locked.
        ValueError: If ``kind`` is not a known cache kind, or ``cache_reminder`` is given off
            Windows or with ``memory``, raised before anything is opened or written. On Linux,
            also if the file's cache is already open in this process with the other
            ``keyring_unlock_prompt``: contexts naming one file share one cache object.
        FileExistsError: If a directory stands where the shortcut's file would go.
    """
    if kind not in ("memory", "disk"):
        raise ValueError(f"cache must be 'memory' or 'disk', not {kind!r}")
    if cache_reminder is not None:
        if not _WINDOWS:
            raise ValueError(
                "cache_reminder is only available on Windows. Elsewhere the tokens are kept "
                "in the Keychain or the keyring, not in the folder a reminder would open."
            )
        if kind != "disk":
            raise ValueError("cache_reminder needs cache='disk'; a memory cache is not on disk")
    if kind == "memory":
        return msal.TokenCache()

    path = _disk_cache_path(cache_path)
    cache = _shared_disk_cache(path, keyring_unlock_prompt)
    if cache_reminder is not None:
        _place_reminder(path, Path(cache_reminder))
    return cache


def _disk_cache_path(cache_path: str | Path | None) -> Path:
    """Return the disk cache's file, with ``~`` expanded.

    msal-extensions expands ``~`` in the file's path, so it is expanded here too: the reminder
    then opens the file's real folder, and every name for the file finds the same cache.

    Args:
        cache_path: The file as given, or None for :func:`default_cache_path`.

    Returns:
        The file.
    """
    return Path(cache_path).expanduser() if cache_path is not None else default_cache_path()


def _shared_disk_cache(
    path: Path, keyring_unlock_prompt: bool, refuse_plain_text: bool = True
) -> DiskTokenCache:
    """Return this process's disk cache for a file, opening it if it is not open yet.

    Args:
        path: The cache file, with ``~`` expanded.
        keyring_unlock_prompt: Linux only: what to do when the keyring is locked.
        refuse_plain_text: Linux only: refuse a plain-text default keyring when opening.
            False to open it for deleting: a cache not open yet is then opened without the
            check, and not kept for this process, so a context opening the file later opens
            it with the check, instead of being handed this one.

    Returns:
        The cache every context naming the file shares, or, opened for deleting, the cache
        open already or a new one of its own.

    Raises:
        CacheEncryptionUnavailable: If the platform cannot encrypt the file.
        KeyringLocked: On Linux, if the keyring is locked and stays locked.
        ValueError: On Linux, if the cache is open with the other ``keyring_unlock_prompt``.
    """
    key = os.path.normcase(path.resolve())
    with _disk_caches_guard:
        cache = _disk_caches.get(key)
        if cache is None:
            cache = _open_disk_cache(path, keyring_unlock_prompt, refuse_plain_text)
            if refuse_plain_text:
                _disk_caches[key] = cache
        elif cache.keyring_unlock_prompt not in (None, keyring_unlock_prompt):
            raise ValueError(
                f"The token cache {path} is already open in this process with "
                f"keyring_unlock_prompt={cache.keyring_unlock_prompt}. Contexts naming one "
                "cache file share one cache, so they must give the same keyring_unlock_prompt."
            )
    return cache


def delete_cache(
    cache_path: str | Path | None = None, *, keyring_unlock_prompt: bool = True
) -> None:
    """Delete the encrypted disk cache: its tokens, its file, and every token of it in this process.

    For when the sign-in it holds is no longer wanted, such as when testing ends. On Windows the
    file is overwritten with an empty cache first, so it holds no token even should the delete
    fail, then deleted, with the temporary file a stopped write may have left beside it. On
    Linux the keyring item holding the tokens is deleted, then the file. Nothing is written to
    the keyring, and a default keyring that stores secrets unencrypted does not stop it, since
    deleting takes the tokens out of it. Contexts in this process sharing the cache lose its
    tokens too, so none writes them back; what they sign in to afterwards is written as usual.
    No cache to delete is not an error.

    Two things it cannot reach. Another process with the cache open writes its tokens back
    at its next write: stop it first. And a context keeps the access tokens it holds in its
    own memory until they expire.

    Windows and Linux only. On macOS the tokens are in the Keychain, which this does not reach.

    Args:
        cache_path: The cache file, as given to ``AuthContext(cache_path=)``. Defaults to
            :func:`default_cache_path`.
        keyring_unlock_prompt: Linux only: when the keyring is locked, True shows the
            desktop's unlock prompt, and False raises :class:`KeyringLocked`. Give the same
            value as the contexts in this process using the cache. Ignored elsewhere.

    Raises:
        NotImplementedError: On macOS, before anything is opened.
        CacheEncryptionUnavailable: If the cache cannot be opened: DPAPI cannot be used, or on
            Linux there is no ``disk-cache`` extra or no keyring.
        KeyringLocked: On Linux, if the keyring is locked and stays locked.
        ValueError: On Linux, if the cache is open in this process with the other
            ``keyring_unlock_prompt``.
        OSError: If the file could not be overwritten or deleted. A file another process is
            reading is tried again for about a second.
    """
    if not (_WINDOWS or _LINUX):
        raise NotImplementedError(
            "delete_cache() is only available on Windows and Linux. On macOS the tokens are "
            "kept in the Keychain, which it does not reach."
        )
    path = _disk_cache_path(cache_path)
    _shared_disk_cache(path, keyring_unlock_prompt, refuse_plain_text=False).delete()


def _reminder_file(target: Path) -> Path:
    """Return the reminder's file for a ``cache_reminder`` path.

    Args:
        target: A path ending in ``.url``, which is the file itself, or a folder.

    Returns:
        The file, with ``~`` expanded.
    """
    target = target.expanduser()
    return target if target.suffix.lower() == ".url" else target / _REMINDER_NAME


def _place_reminder(cache_path: Path, reminder: Path) -> Path:
    """Put the reminder, an Internet Shortcut opening the folder that holds ``cache_path``.

    An existing file is replaced, so the reminder always points at the current cache. It is
    deleted first and the new one created only if nothing is there, so a link put in its
    place is never followed. A directory is left alone, since removing it could take
    someone's files.

    Args:
        cache_path: The cache file; it need not exist yet.
        reminder: The ``cache_reminder`` path: the file itself or a folder for it.

    Returns:
        The reminder's file.

    Raises:
        FileExistsError: If a directory stands where the file would go.
    """
    target = cache_path.resolve().parent
    link = _reminder_file(reminder)
    if link.is_dir() and not link.is_symlink():
        raise FileExistsError(f"{link} is a directory, not a reminder; not replacing it")
    link.parent.mkdir(parents=True, exist_ok=True)
    link.unlink(missing_ok=True)
    with link.open("x", encoding="utf-8") as file:
        file.write(f"[InternetShortcut]\nURL={target.as_uri()}/\n")
    return link


def _open_disk_cache(
    path: Path, keyring_unlock_prompt: bool, refuse_plain_text: bool = True
) -> DiskTokenCache:
    """Open the encrypted disk cache at a file, creating its directory.

    Args:
        path: The cache file.
        keyring_unlock_prompt: Linux only: what to do when the keyring is locked.
        refuse_plain_text: Linux only: refuse a plain-text default keyring when opening.

    Returns:
        The cache.

    Raises:
        CacheEncryptionUnavailable: If the platform cannot encrypt the file.
        KeyringLocked: On Linux, if the keyring is locked and stays locked.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if _LINUX:
        # The full path, so every name for the file finds the same keyring item.
        return DiskTokenCache(
            _SecretServicePersistence(str(path.resolve()), keyring_unlock_prompt, refuse_plain_text)
        )
    try:
        persistence = msal_extensions.build_encrypted_persistence(str(path))
    except Exception as exc:
        raise CacheEncryptionUnavailable(
            f"Cannot create an encrypted token cache on this platform: {exc}. "
            "Use cache='memory' instead."
        ) from exc
    if not getattr(persistence, "is_encrypted", False):
        raise CacheEncryptionUnavailable(
            "The token cache persistence on this platform is not encrypted. "
            "Use cache='memory' instead."
        )
    if isinstance(persistence, msal_extensions.FilePersistenceWithDataProtection):
        # Windows: the file holds the tokens, so it is replaced whole. On macOS the tokens are
        # in the Keychain, and the file only carries the time of the last write.
        persistence = _AtomicDpapiPersistence(str(path))
    return DiskTokenCache(persistence)
