"""Unit tests for the Linux disk cache, kept in the Secret Service keyring.

On Linux the disk cache keeps its tokens in the desktop's keyring (GNOME Keyring, KWallet)
through ``secretstorage``, and the cache file holds no token. These tests replace
``secretstorage`` with a fake of the keyring's default collection, so they run on any platform
and never touch the real keyring, and so they can lock the keyring and answer its unlock prompt.
GNOME Keyring's keyring files are looked for under temporary folders, never the real ones.
The real keyring is used in ``tests/integration/test_secret_service_cache.py``.
"""

from __future__ import annotations

import json
import os
import sys
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal

import msal
import msal_extensions
import pytest

from azure_auth import (
    AuthContext,
    CacheEncryptionUnavailable,
    KeyringLocked,
    Tenant,
    delete_cache,
)
from azure_auth.auth.cache import build_cache
from azure_auth.clouds import COMMERCIAL

pytestmark = pytest.mark.unit

_TOKEN = "token-that-must-stay-out-of-the-file"
_ACCESS_TOKEN = msal.TokenCache.CredentialType.ACCESS_TOKEN
# Where the Secret Service's "default" alias points, and the start of a real collection's path.
_DEFAULT_ALIAS = "/org/freedesktop/secrets/aliases/default"
_COLLECTIONS = "/org/freedesktop/secrets/collection/"
# The first bytes of GNOME Keyring's encrypted keyring file, and a plain-text keyring file.
_ENCRYPTED_KEYRING = b"GnomeKeyring\n\r\0\n" + b"\x00\x01binary-rest"
_PLAIN_TEXT_KEYRING = b"[keyring]\ndisplay-name=Default keyring\nctime=0\n\n[1]\nsecret=x\n"


class _SecretStorageError(Exception):
    """Stands in for ``secretstorage.SecretStorageException``."""


class _ServiceNotAvailable(_SecretStorageError):
    """Stands in for ``secretstorage.SecretServiceNotAvailableException``."""


class _Locked(_SecretStorageError):
    """Stands in for ``secretstorage.LockedException``."""


class _DBusErrorResponse(Exception):
    """Stands in for jeepney's: a D-Bus error reply secretstorage has no name for."""


class _NotFound(_SecretStorageError):
    """Stands in for ``secretstorage.ItemNotFoundException``."""


class _Keyring:
    """The Secret Service's collections, as ``secretstorage`` shows them.

    Each collection keeps items of its own, found by its object path. The "default" alias
    points at one of them, and can be moved while the cache is in use.

    Attributes:
        available: False when no Secret Service answers on the session bus.
        locked: Whether the collections are locked.
        unlock_answer: What the person does with the unlock prompt.
        unlock_requests: How many times the unlock prompt was shown.
        writes: How many items were created.
        locks_after_check: Lock the collection right after it reports whether it is locked,
            as when the person locks it in that moment.
        alias_moves_after_check: Point the alias at this collection right after a collection
            reports whether it is locked, as when the person changes the default keyring in
            that moment.
        collection_path: The collection the "default" alias points at, or None when there is
            no default keyring yet: then ``get_default_collection`` creates
            ``created_path``.
        created_path: The collection ``get_default_collection`` creates.
        read_alias: False when the service does not answer ``ReadAlias``.
        collections: Each collection's items, by its object path.
        connect_error: Raised by ``dbus_init``, as a bus socket that cannot be used does.
        search_error: Raised by ``search_items``, as a D-Bus error reply does.
    """

    def __init__(self) -> None:
        self.available = True
        self.connect_error: Exception | None = None
        self.search_error: Exception | None = None
        self.locked = False
        self.locks_after_check = False
        self.alias_moves_after_check: str | None = None
        self.unlock_answer: Literal["accept", "dismiss", "ignore"] = "accept"
        self.unlock_requests = 0
        self.writes = 0
        self.collection_path: str | None = _COLLECTIONS + "login"
        self.created_path = _COLLECTIONS + "default"
        self.read_alias = True
        self.collections: dict[str, list[_Item]] = {}

    @property
    def items(self) -> list[_Item]:
        """The items of the collection the alias points at now."""
        return self.store(self.collection_path or self.created_path)

    def store(self, collection_path: str) -> list[_Item]:
        """Return a collection's items, by its object path."""
        return self.collections.setdefault(collection_path, [])

    def secrets(self) -> list[str]:
        """Return every secret in the collection the alias points at, as text."""
        return [item.secret.decode("utf-8") for item in self.items]


class _Item:
    """A keyring item, as ``secretstorage.Item`` shows it."""

    def __init__(
        self,
        keyring: _Keyring,
        store: list[_Item],
        label: str,
        attributes: dict[str, str],
        secret: bytes,
    ) -> None:
        self._keyring = keyring
        self._store = store
        self.label = label
        self.attributes = dict(attributes)
        self.secret = secret

    def get_secret(self) -> bytes:
        """Return the secret; a locked collection refuses, as the real one does."""
        if self._keyring.locked:
            raise _Locked("Item is locked!")
        return self.secret

    def delete(self) -> None:
        """Remove the item from its collection."""
        self._store.remove(self)


class _Collection:
    """A collection, as ``secretstorage.Collection`` shows it.

    Reached through the alias's path, it is whichever collection the alias points at at each
    call, as the real service resolves it.
    """

    def __init__(self, keyring: _Keyring, collection_path: str = _DEFAULT_ALIAS) -> None:
        self._keyring = keyring
        self.collection_path = collection_path

    def _items(self) -> list[_Item]:
        if self.collection_path == _DEFAULT_ALIAS:
            return self._keyring.items
        return self._keyring.store(self.collection_path)

    def is_locked(self) -> bool:
        locked = self._keyring.locked
        if self._keyring.locks_after_check:
            self._keyring.locked = True
        if self._keyring.alias_moves_after_check is not None:
            self._keyring.collection_path = self._keyring.alias_moves_after_check
        return locked

    def unlock(self, timeout: float | None = None) -> bool:
        """Show the unlock prompt; return True when it was dismissed, as the real one does."""
        self._keyring.unlock_requests += 1
        if self._keyring.unlock_answer == "ignore":
            raise TimeoutError("prompt not answered")
        if self._keyring.unlock_answer == "dismiss":
            return True
        self._keyring.locked = False
        return False

    def search_items(self, attributes: dict[str, str]) -> Iterator[_Item]:
        if self._keyring.search_error is not None:
            raise self._keyring.search_error
        for item in list(self._items()):
            if all(item.attributes.get(key) == value for key, value in attributes.items()):
                yield item

    def create_item(
        self,
        label: str,
        attributes: dict[str, str],
        secret: bytes,
        replace: bool = False,
        content_type: str = "text/plain",
    ) -> _Item:
        if self._keyring.locked:
            raise _Locked("Collection is locked!")
        if replace:
            for old in list(self.search_items(attributes)):
                old.delete()
        store = self._items()
        item = _Item(self._keyring, store, label, attributes, secret)
        store.append(item)
        self._keyring.writes += 1
        return item


class _Connection:
    """A session bus connection; only closing it matters here."""

    def close(self) -> None:
        pass


def _fake_secretstorage(keyring: _Keyring) -> types.ModuleType:
    """Build a ``secretstorage`` module whose collections are ``keyring``'s."""

    def dbus_init() -> _Connection:
        if keyring.connect_error is not None:
            raise keyring.connect_error
        if not keyring.available:
            raise _ServiceNotAvailable("Environment variable DBUS_SESSION_BUS_ADDRESS is unset")
        return _Connection()

    def get_collection_by_alias(connection: _Connection, alias: str) -> _Collection:
        # Resolves the alias through ReadAlias, as the real one does.
        assert alias == "default"
        if not keyring.read_alias or keyring.collection_path is None:
            raise _NotFound("No collection with such alias.")
        return _Collection(keyring, keyring.collection_path)

    def get_default_collection(connection: _Connection) -> _Collection:
        # The alias's path, creating the default keyring when there is none, as the real one.
        if keyring.collection_path is None:
            keyring.collection_path = keyring.created_path
        return _Collection(keyring)

    module = types.ModuleType("secretstorage")
    module.SecretStorageException = _SecretStorageError  # type: ignore[attr-defined]
    module.SecretServiceNotAvailableException = _ServiceNotAvailable  # type: ignore[attr-defined]
    module.LockedException = _Locked  # type: ignore[attr-defined]
    module.ItemNotFoundException = _NotFound  # type: ignore[attr-defined]
    module.dbus_init = dbus_init  # type: ignore[attr-defined]
    module.get_default_collection = get_default_collection  # type: ignore[attr-defined]
    module.get_collection_by_alias = get_collection_by_alias  # type: ignore[attr-defined]
    return module


class _Folders:
    """The folders GNOME Keyring's keyring files are looked for in, all temporary.

    Attributes:
        home: The home folder (``HOME``).
        data_home: ``XDG_DATA_HOME``.
    """

    def __init__(self, home: Path, data_home: Path) -> None:
        self.home = home
        self.data_home = data_home

    def keyring_file(self, name: str, content: bytes, data_home: Path | None = None) -> Path:
        """Write a keyring file, as GNOME Keyring keeps one, and return it.

        Args:
            name: The keyring's name, the file's name without ``.keyring``.
            content: The file's content.
            data_home: The data folder to write it under; defaults to ``data_home``.

        Returns:
            The file.
        """
        folder = (data_home or self.data_home) / "keyrings"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{name}.keyring"
        path.write_bytes(content)
        return path


@pytest.fixture
def folders(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> _Folders:
    """Point ``HOME`` and ``XDG_DATA_HOME`` at temporary folders, away from the real keyrings.

    Returns:
        The folders.
    """
    home = tmp_path_factory.mktemp("home")
    data_home = tmp_path_factory.mktemp("data")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # The home folder, when run on Windows.
    monkeypatch.setenv("XDG_DATA_HOME", str(data_home))
    return _Folders(home, data_home)


@pytest.fixture
def keyring(monkeypatch: pytest.MonkeyPatch, folders: _Folders) -> _Keyring:
    """Behave as on Linux, with a fake keyring, in a process with no disk cache open yet.

    The keyring files GNOME Keyring would keep are looked for in temporary folders
    (:func:`folders`), where there are none until a test writes one.

    Returns:
        The keyring the disk caches use.
    """
    store = _Keyring()
    monkeypatch.setitem(sys.modules, "secretstorage", _fake_secretstorage(store))
    # jeepney comes with secretstorage, on Linux only; these tests run everywhere.
    wrappers = types.ModuleType("jeepney.wrappers")
    wrappers.DBusErrorResponse = _DBusErrorResponse  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "jeepney", types.ModuleType("jeepney"))
    monkeypatch.setitem(sys.modules, "jeepney.wrappers", wrappers)
    monkeypatch.setattr("azure_auth.auth.cache._LINUX", True)
    monkeypatch.setattr("azure_auth.auth.cache._WINDOWS", False)
    monkeypatch.setattr("azure_auth.auth.cache._disk_caches", {})
    return store


def _new_process(monkeypatch: pytest.MonkeyPatch) -> None:
    """Forget the open disk caches, as a new process starts with none."""
    monkeypatch.setattr("azure_auth.auth.cache._disk_caches", {})


def _entry(token: str = _TOKEN, scope: str = "https://graph.microsoft.com/.default") -> Any:
    """Build the event an MSAL cache records after a token response."""
    return {
        "client_id": "app",
        "scope": [scope],
        "token_endpoint": "https://login.microsoftonline.com/tenant/oauth2/v2.0/token",
        "response": {"access_token": token, "expires_in": 3600, "token_type": "Bearer"},
    }


def _tokens(cache: Any) -> list[str]:
    """Return the access tokens a cache holds."""
    return sorted(entry["secret"] for entry in cache.search(_ACCESS_TOKEN, query={}))


# ---------------------------------------------------------------------------- where tokens go


def test_tokens_are_kept_in_the_keyring_and_the_file_holds_none(
    keyring: _Keyring, tmp_path: Path
) -> None:
    path = tmp_path / "cache.bin"
    cache = build_cache("disk", path)
    cache.add(_entry())

    cache.flush()

    assert len(keyring.secrets()) == 1
    assert _TOKEN in keyring.secrets()[0]
    assert _TOKEN not in path.read_text(encoding="utf-8")


def test_a_later_process_reads_the_tokens_back(
    keyring: _Keyring, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "cache.bin"
    cache = build_cache("disk", path)
    cache.add(_entry())
    cache.flush()

    _new_process(monkeypatch)

    assert _tokens(build_cache("disk", path)) == [_TOKEN]


def test_each_cache_file_has_a_keyring_item_of_its_own(
    keyring: _Keyring, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = build_cache("disk", tmp_path / "first.bin")
    second = build_cache("disk", tmp_path / "second.bin")
    first.add(_entry("first"))
    second.add(_entry("second"))
    first.flush()
    second.flush()

    _new_process(monkeypatch)

    assert _tokens(build_cache("disk", tmp_path / "first.bin")) == ["first"]
    assert _tokens(build_cache("disk", tmp_path / "second.bin")) == ["second"]


def test_another_process_write_in_the_same_clock_tick_is_seen(
    keyring: _Keyring, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The file holds no token, so its size never changes. Two writes in one tick of the file
    # system's clock leave the same modification time, and a cache comparing only those would
    # miss the second write, then overwrite it at its own next flush.
    path = tmp_path / "cache.bin"
    mine = build_cache("disk", path)
    mine.add(_entry("mine"))
    mine.flush()
    as_i_wrote_it = os.stat(path)

    _new_process(monkeypatch)
    theirs = build_cache("disk", path)
    theirs.add(_entry("theirs", scope="Other.Read"))
    theirs.flush()
    os.utime(path, ns=(as_i_wrote_it.st_atime_ns, as_i_wrote_it.st_mtime_ns))

    assert _tokens(mine) == ["mine", "theirs"]


def test_a_keyring_item_deleted_by_hand_is_an_empty_cache(
    keyring: _Keyring, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A person can delete the item in the keyring's own tool and leave the file behind.
    path = tmp_path / "cache.bin"
    cache = build_cache("disk", path)
    cache.add(_entry())
    cache.flush()
    keyring.items.clear()

    _new_process(monkeypatch)

    assert _tokens(build_cache("disk", path)) == []


# ---------------------------------------------------------------------------- no keyring


def test_without_secretstorage_the_error_names_the_extra(
    keyring: _Keyring, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "secretstorage", None)

    with pytest.raises(CacheEncryptionUnavailable, match=r"azure-auth\[disk-cache\]"):
        build_cache("disk", tmp_path / "cache.bin")


def test_without_a_secret_service_the_disk_cache_is_unavailable(
    keyring: _Keyring, tmp_path: Path
) -> None:
    keyring.available = False

    with pytest.raises(CacheEncryptionUnavailable, match="DBUS_SESSION_BUS_ADDRESS"):
        build_cache("disk", tmp_path / "cache.bin")


@pytest.mark.regression
@pytest.mark.parametrize(
    "error",
    [
        # A tmux or SSH session that outlived the desktop session's bus socket.
        FileNotFoundError(2, "No such file or directory"),
        # su without a login shell keeps another user's /run/user/<uid>/bus.
        PermissionError(13, "Permission denied"),
    ],
    ids=["socket-gone", "socket-not-ours"],
)
def test_a_bus_socket_that_cannot_be_used_makes_the_disk_cache_unavailable(
    keyring: _Keyring, tmp_path: Path, error: OSError
) -> None:
    keyring.connect_error = error

    with pytest.raises(CacheEncryptionUnavailable, match=error.strerror or "") as caught:
        build_cache("disk", tmp_path / "cache.bin")

    assert caught.value.__cause__ is error


@pytest.mark.regression
def test_a_dbus_error_reply_makes_the_disk_cache_unavailable(
    keyring: _Keyring, tmp_path: Path
) -> None:
    # A keyring such as KeePassXC or KWallet denying this client.
    denied = _DBusErrorResponse("org.freedesktop.DBus.Error.AccessDenied")
    keyring.search_error = denied

    with pytest.raises(CacheEncryptionUnavailable, match="AccessDenied") as caught:
        delete_cache(tmp_path / "cache.bin")

    assert caught.value.__cause__ is denied


# ---------------------------------------------------------------------------- a locked keyring


def test_a_locked_keyring_is_unlocked_through_the_prompt(keyring: _Keyring, tmp_path: Path) -> None:
    keyring.locked = True

    cache = build_cache("disk", tmp_path / "cache.bin")
    cache.add(_entry())
    cache.flush()

    assert keyring.unlock_requests == 1
    assert len(keyring.secrets()) == 1


def test_a_dismissed_unlock_prompt_raises_keyring_locked(keyring: _Keyring, tmp_path: Path) -> None:
    keyring.locked = True
    keyring.unlock_answer = "dismiss"

    with pytest.raises(KeyringLocked, match="dismissed"):
        build_cache("disk", tmp_path / "cache.bin")


def test_an_unanswered_unlock_prompt_raises_keyring_locked(
    keyring: _Keyring, tmp_path: Path
) -> None:
    keyring.locked = True
    keyring.unlock_answer = "ignore"

    with pytest.raises(KeyringLocked, match="not answered"):
        build_cache("disk", tmp_path / "cache.bin")


def test_without_the_prompt_a_locked_keyring_raises_and_shows_no_prompt(
    keyring: _Keyring, tmp_path: Path
) -> None:
    keyring.locked = True

    with pytest.raises(KeyringLocked, match="keyring_unlock_prompt") as caught:
        build_cache("disk", tmp_path / "cache.bin", keyring_unlock_prompt=False)

    assert keyring.unlock_requests == 0
    # A consumer catching CacheEncryptionUnavailable handles a locked keyring too.
    assert isinstance(caught.value, CacheEncryptionUnavailable)


def test_a_keyring_locked_after_opening_is_unlocked_again_at_the_next_write(
    keyring: _Keyring, tmp_path: Path
) -> None:
    cache = build_cache("disk", tmp_path / "cache.bin")
    cache.add(_entry())
    keyring.locked = True

    cache.flush()

    assert keyring.unlock_requests == 1
    assert len(keyring.secrets()) == 1


def test_without_the_prompt_a_keyring_locked_after_opening_fails_the_next_write(
    keyring: _Keyring, tmp_path: Path
) -> None:
    cache = build_cache("disk", tmp_path / "cache.bin", keyring_unlock_prompt=False)
    cache.add(_entry())
    keyring.locked = True

    with pytest.raises(KeyringLocked):
        cache.flush()

    assert keyring.unlock_requests == 0


def test_without_the_prompt_a_keyring_locked_after_opening_fails_the_next_read(
    keyring: _Keyring, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "cache.bin"
    mine = build_cache("disk", path, keyring_unlock_prompt=False)
    _new_process(monkeypatch)
    theirs = build_cache("disk", path)
    theirs.add(_entry("theirs"))
    theirs.flush()
    keyring.locked = True

    with pytest.raises(KeyringLocked):
        _tokens(mine)

    assert keyring.unlock_requests == 0


def test_a_keyring_locked_while_in_use_raises_keyring_locked(
    keyring: _Keyring, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Locked between the check and the read: secretstorage raises its own LockedException,
    # which a consumer catching KeyringLocked must still see as a locked keyring.
    path = tmp_path / "cache.bin"
    mine = build_cache("disk", path)
    _new_process(monkeypatch)
    theirs = build_cache("disk", path)
    theirs.add(_entry("theirs"))
    theirs.flush()
    keyring.locks_after_check = True

    with pytest.raises(KeyringLocked, match="locked while it was being used"):
        _tokens(mine)


# ---------------------------------------------------------------------------- a plain-text keyring


def test_a_plain_text_default_keyring_is_refused(
    keyring: _Keyring, folders: _Folders, tmp_path: Path
) -> None:
    # GNOME Keyring keeps a keyring with no password as a plain-text file: every secret in it
    # is on disk unencrypted.
    folders.keyring_file("login", _PLAIN_TEXT_KEYRING)

    with pytest.raises(CacheEncryptionUnavailable) as caught:
        build_cache("disk", tmp_path / "cache.bin")

    message = str(caught.value)
    assert "unencrypted on disk" in message
    assert "password" in message
    assert "Seahorse" in message
    assert "encrypted keyring the default" in message
    assert "cache='memory'" in message
    assert not isinstance(caught.value, KeyringLocked)
    assert keyring.items == []


def test_an_encrypted_default_keyring_is_used(
    keyring: _Keyring, folders: _Folders, tmp_path: Path
) -> None:
    folders.keyring_file("login", _ENCRYPTED_KEYRING)

    cache = build_cache("disk", tmp_path / "cache.bin")
    cache.add(_entry())
    cache.flush()

    assert len(keyring.secrets()) == 1
    assert cache._persistence.is_encrypted is True


def test_a_keyring_with_no_file_is_used(keyring: _Keyring, tmp_path: Path) -> None:
    # KWallet, KeePassXC and other providers keep no GNOME Keyring file, and neither does
    # GNOME Keyring's in-memory "session" collection.
    keyring.collection_path = _COLLECTIONS + "session"

    cache = build_cache("disk", tmp_path / "cache.bin")
    cache.add(_entry())
    cache.flush()

    assert len(keyring.secrets()) == 1


def test_a_default_keyring_created_on_first_use_is_checked(
    keyring: _Keyring, folders: _Folders, tmp_path: Path
) -> None:
    # With no default keyring yet, the cache has one created, then checks that one.
    keyring.collection_path = None
    folders.keyring_file("default", _PLAIN_TEXT_KEYRING)

    with pytest.raises(CacheEncryptionUnavailable, match="unencrypted on disk"):
        build_cache("disk", tmp_path / "cache.bin")

    assert keyring.collection_path == _COLLECTIONS + "default"


def test_a_default_keyring_created_on_first_use_is_used(keyring: _Keyring, tmp_path: Path) -> None:
    keyring.collection_path = None

    cache = build_cache("disk", tmp_path / "cache.bin")
    cache.add(_entry())
    cache.flush()

    assert len(keyring.store(_COLLECTIONS + "default")) == 1


def test_a_service_without_read_alias_is_used(keyring: _Keyring, tmp_path: Path) -> None:
    # Without ReadAlias there is no collection path to find a file by: nothing to check.
    keyring.read_alias = False

    cache = build_cache("disk", tmp_path / "cache.bin")
    cache.add(_entry())
    cache.flush()

    assert len(keyring.secrets()) == 1


def test_the_collection_checked_is_the_one_written(
    keyring: _Keyring, folders: _Folders, tmp_path: Path
) -> None:
    # The alias can move between the check and the write, and the unlock prompt between them
    # can wait two minutes. The write goes to the collection that was checked.
    folders.keyring_file("login", _ENCRYPTED_KEYRING)
    folders.keyring_file("Default_keyring", _PLAIN_TEXT_KEYRING)
    cache = build_cache("disk", tmp_path / "cache.bin")
    cache.add(_entry())
    keyring.alias_moves_after_check = _COLLECTIONS + "Default_5fkeyring"

    cache.flush()

    assert len(keyring.store(_COLLECTIONS + "login")) == 1
    assert keyring.store(_COLLECTIONS + "Default_5fkeyring") == []


def test_a_default_changed_to_a_plain_text_keyring_is_refused_at_the_next_read(
    keyring: _Keyring, folders: _Folders, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folders.keyring_file("login", _ENCRYPTED_KEYRING)
    path = tmp_path / "cache.bin"
    mine = build_cache("disk", path)
    _new_process(monkeypatch)
    theirs = build_cache("disk", path)
    theirs.add(_entry("theirs"))
    theirs.flush()
    folders.keyring_file("login", _PLAIN_TEXT_KEYRING)

    with pytest.raises(CacheEncryptionUnavailable, match="unencrypted on disk"):
        _tokens(mine)


def test_a_locked_plain_text_keyring_is_refused_without_the_unlock_prompt(
    keyring: _Keyring, folders: _Folders, tmp_path: Path
) -> None:
    keyring.locked = True
    folders.keyring_file("login", _PLAIN_TEXT_KEYRING)

    with pytest.raises(CacheEncryptionUnavailable, match="unencrypted on disk"):
        build_cache("disk", tmp_path / "cache.bin")

    assert keyring.unlock_requests == 0


def test_an_empty_keyring_file_is_refused(
    keyring: _Keyring, folders: _Folders, tmp_path: Path
) -> None:
    folders.keyring_file("login", b"")

    with pytest.raises(CacheEncryptionUnavailable, match="unencrypted on disk"):
        build_cache("disk", tmp_path / "cache.bin")


def test_a_default_changed_to_a_plain_text_keyring_is_refused_at_the_next_use(
    keyring: _Keyring, folders: _Folders, tmp_path: Path
) -> None:
    # The default keyring can be changed while the process runs, so each use checks again.
    folders.keyring_file("login", _ENCRYPTED_KEYRING)
    cache = build_cache("disk", tmp_path / "cache.bin")
    cache.add(_entry())
    folders.keyring_file("Default_keyring", _PLAIN_TEXT_KEYRING)
    keyring.collection_path = _COLLECTIONS + "Default_5fkeyring"

    with pytest.raises(CacheEncryptionUnavailable, match="unencrypted on disk"):
        cache.flush()

    assert keyring.items == []
    assert cache._persistence.is_encrypted is False


def test_the_keyring_file_is_looked_for_under_xdg_data_home(
    keyring: _Keyring, folders: _Folders, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    elsewhere = tmp_path / "elsewhere"
    monkeypatch.setenv("XDG_DATA_HOME", str(elsewhere))
    # The default folder holds an encrypted keyring of the same name, which must not be read.
    folders.keyring_file("login", _ENCRYPTED_KEYRING, data_home=folders.home / ".local/share")
    folders.keyring_file("login", _PLAIN_TEXT_KEYRING, data_home=elsewhere)

    with pytest.raises(CacheEncryptionUnavailable, match="unencrypted on disk"):
        build_cache("disk", tmp_path / "cache.bin")


@pytest.mark.parametrize("data_home", [None, ""], ids=["unset", "empty"])
def test_without_xdg_data_home_the_keyring_file_is_under_the_home_folder(
    keyring: _Keyring,
    folders: _Folders,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    data_home: str | None,
) -> None:
    if data_home is None:
        monkeypatch.delenv("XDG_DATA_HOME")
    else:
        monkeypatch.setenv("XDG_DATA_HOME", data_home)
    folders.keyring_file("login", _PLAIN_TEXT_KEYRING, data_home=folders.home / ".local/share")

    with pytest.raises(CacheEncryptionUnavailable, match="unencrypted on disk"):
        build_cache("disk", tmp_path / "cache.bin")


def test_the_old_keyring_folder_is_used_when_the_new_one_is_missing(
    keyring: _Keyring, folders: _Folders, tmp_path: Path
) -> None:
    # GNOME Keyring keeps using ~/.gnome2/keyrings when it exists and the XDG folder does not.
    old = folders.home / ".gnome2" / "keyrings"
    old.mkdir(parents=True)
    (old / "login.keyring").write_bytes(_PLAIN_TEXT_KEYRING)

    with pytest.raises(CacheEncryptionUnavailable, match="unencrypted on disk"):
        build_cache("disk", tmp_path / "cache.bin")


@pytest.mark.parametrize(
    ("element", "name"),
    [
        ("login", "login"),
        ("Default_5fkeyring", "Default_keyring"),
        ("My_20keys", "My keys"),
        ("a_5fb_20c_2e2", "a_b c.2"),
        ("caf_c3_a9", "caf\u00e9"),
        ("odd_zz_", "odd_zz_"),
    ],
)
def test_the_keyring_name_is_unescaped_from_the_collection_path(
    keyring: _Keyring, folders: _Folders, tmp_path: Path, element: str, name: str
) -> None:
    # GNOME Keyring writes each byte of the name but an ASCII letter or digit as "_" and two
    # hex digits, and reads "_" not followed by two hex digits as itself.
    keyring.collection_path = _COLLECTIONS + element
    folders.keyring_file(name, _PLAIN_TEXT_KEYRING)

    with pytest.raises(CacheEncryptionUnavailable, match="unencrypted on disk"):
        build_cache("disk", tmp_path / "cache.bin")


@pytest.mark.parametrize(
    "collection_path",
    [
        "/org/example/wallets/login",
        _COLLECTIONS,
        _COLLECTIONS + "a_2fb",
    ],
    ids=["another-provider", "no-name", "slash-in-name"],
)
def test_a_collection_path_that_names_no_keyring_file_is_used(
    keyring: _Keyring, folders: _Folders, tmp_path: Path, collection_path: str
) -> None:
    # GNOME Keyring's file names hold no "/", so "a_2fb" must not be read as a/b.keyring.
    keyring.collection_path = collection_path
    folders.keyring_file("login", _PLAIN_TEXT_KEYRING)
    (folders.data_home / "keyrings" / "a").mkdir()
    (folders.data_home / "keyrings" / "a" / "b.keyring").write_bytes(_PLAIN_TEXT_KEYRING)

    cache = build_cache("disk", tmp_path / "cache.bin")
    cache.add(_entry())
    cache.flush()

    assert len(keyring.secrets()) == 1


def test_a_keyring_file_that_cannot_be_read_is_refused(
    keyring: _Keyring, folders: _Folders, tmp_path: Path
) -> None:
    file = folders.data_home / "keyrings" / "login.keyring"
    file.mkdir(parents=True)

    with pytest.raises(CacheEncryptionUnavailable, match="Cannot tell whether") as caught:
        build_cache("disk", tmp_path / "cache.bin")

    assert str(caught.value).count(str(file)) == 1


# ---------------------------------------------------------------------------- line breaks


def test_the_saved_secret_is_one_line_of_json(keyring: _Keyring, tmp_path: Path) -> None:
    # GNOME Keyring's plain-text format writes the secret unescaped, so a line break in it
    # makes the whole keyring unreadable.
    cache = build_cache("disk", tmp_path / "cache.bin")
    cache.add(_entry())

    cache.flush()

    (secret,) = keyring.secrets()
    assert "\n" not in secret
    assert "\r" not in secret
    assert json.loads(secret) == json.loads(cache.serialize())


def test_a_multi_line_item_from_an_older_version_still_loads(
    keyring: _Keyring, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "cache.bin"
    cache = build_cache("disk", path)
    cache.add(_entry())
    cache.flush()
    # Older versions saved MSAL's own serialization: indented JSON over many lines.
    keyring.items[0].secret = cache.serialize().encode("utf-8")
    assert b"\n" in keyring.items[0].secret

    _new_process(monkeypatch)

    assert _tokens(build_cache("disk", path)) == [_TOKEN]


@pytest.mark.regression
def test_a_cache_whose_json_has_line_breaks_is_saved_as_one_line(
    keyring: _Keyring, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A multi-line secret broke a plain-text GNOME keyring: at the daemon's next start it
    # refused the whole file and made a new, empty default keyring.
    path = tmp_path / "cache.bin"
    cache = build_cache("disk", path)
    cache.add(_entry("first\nline\r\nbreaks"))
    cache.add(_entry("second", scope="Other.Read"))
    assert "\n" in cache.serialize()

    cache.flush()

    (secret,) = keyring.secrets()
    assert secret.splitlines() == [secret]
    _new_process(monkeypatch)
    assert _tokens(build_cache("disk", path)) == ["first\nline\r\nbreaks", "second"]


# ---------------------------------------------------------------------------- one setting per file


def test_a_second_context_with_another_prompt_setting_for_the_file_is_refused(
    keyring: _Keyring, tmp_path: Path
) -> None:
    # Contexts naming one file share one cache object, which MSAL calls without saying which
    # context is asking, so it can only act on one setting.
    path = tmp_path / "cache.bin"
    build_cache("disk", path, keyring_unlock_prompt=True)

    with pytest.raises(ValueError, match="keyring_unlock_prompt"):
        build_cache("disk", path, keyring_unlock_prompt=False)

    assert build_cache("disk", tmp_path / "other.bin", keyring_unlock_prompt=False)


def test_the_prompt_setting_changes_nothing_off_linux(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Windows has nothing to unlock, and macOS decides for itself when to ask.
    monkeypatch.setattr("azure_auth.auth.cache._LINUX", False)
    monkeypatch.setattr("azure_auth.auth.cache._disk_caches", {})
    monkeypatch.setattr("msal_extensions.build_encrypted_persistence", _PlainPersistence)
    path = tmp_path / "cache.bin"

    first = build_cache("disk", path, keyring_unlock_prompt=True)

    assert build_cache("disk", path, keyring_unlock_prompt=False) is first


# msal-extensions ships no types, so mypy sees its class as Any.
class _PlainPersistence(msal_extensions.FilePersistence):  # type: ignore[misc]
    """A plain file standing in for the Windows or macOS persistence."""

    is_encrypted = True


# ---------------------------------------------------------------------------- deleting


def test_deleting_the_cache_removes_its_keyring_item_and_file(
    keyring: _Keyring, tmp_path: Path
) -> None:
    path = tmp_path / "cache.bin"
    cache = build_cache("disk", path)
    cache.add(_entry())
    cache.flush()

    delete_cache(path)

    assert keyring.items == []
    assert list(tmp_path.iterdir()) == []
    assert _tokens(cache) == []


def test_deleting_leaves_the_keyring_items_of_other_cache_files(
    keyring: _Keyring, tmp_path: Path
) -> None:
    kept = build_cache("disk", tmp_path / "kept.bin")
    kept.add(_entry("kept"))
    kept.flush()
    deleted = build_cache("disk", tmp_path / "deleted.bin")
    deleted.add(_entry("deleted"))
    deleted.flush()

    delete_cache(tmp_path / "deleted.bin")

    assert len(keyring.items) == 1
    assert "kept" in keyring.secrets()[0]


def test_deleting_writes_nothing_to_the_keyring(keyring: _Keyring, tmp_path: Path) -> None:
    path = tmp_path / "cache.bin"
    cache = build_cache("disk", path)
    cache.add(_entry())
    cache.flush()

    cache.delete()

    assert keyring.writes == 1
    assert keyring.items == []


def test_delete_cache_works_on_a_plain_text_default_keyring(
    keyring: _Keyring, folders: _Folders, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Deleting takes the tokens out of a keyring that stores them unencrypted: never refused.
    folders.keyring_file("login", _ENCRYPTED_KEYRING)
    path = tmp_path / "cache.bin"
    cache = build_cache("disk", path)
    cache.add(_entry())
    cache.flush()
    folders.keyring_file("login", _PLAIN_TEXT_KEYRING)
    _new_process(monkeypatch)

    delete_cache(path)

    assert keyring.items == []
    assert keyring.writes == 1
    assert list(tmp_path.iterdir()) == []


def test_a_cache_opened_to_be_deleted_is_not_kept_for_later_use(
    keyring: _Keyring, folders: _Folders, tmp_path: Path
) -> None:
    # delete_cache() opens a cache without the plain-text check. A cache opened after it, in
    # the same process, is opened with the check, not handed that one.
    folders.keyring_file("login", _PLAIN_TEXT_KEYRING)
    path = tmp_path / "cache.bin"
    delete_cache(path)

    with pytest.raises(CacheEncryptionUnavailable, match="unencrypted on disk"):
        build_cache("disk", path)


def test_an_open_cache_is_deleted_from_a_plain_text_default_keyring(
    keyring: _Keyring, folders: _Folders, tmp_path: Path
) -> None:
    folders.keyring_file("login", _ENCRYPTED_KEYRING)
    cache = build_cache("disk", tmp_path / "cache.bin")
    cache.add(_entry())
    cache.flush()
    folders.keyring_file("login", _PLAIN_TEXT_KEYRING)

    cache.delete()

    assert keyring.items == []
    assert keyring.writes == 1
    assert _tokens(cache) == []


# ---------------------------------------------------------------------------- AuthContext


def test_a_context_passes_its_prompt_setting_to_the_cache(
    keyring: _Keyring, tmp_path: Path
) -> None:
    keyring.locked = True

    with pytest.raises(KeyringLocked):
        AuthContext(
            Tenant("11111111-2222-3333-4444-555555555555", COMMERCIAL),
            username="admin@contoso.com",
            cache="disk",
            cache_path=tmp_path / "cache.bin",
            keyring_unlock_prompt=False,
        )

    assert keyring.unlock_requests == 0
