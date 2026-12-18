"""Unit tests for the Linux disk cache, kept in the Secret Service keyring.

On Linux the disk cache keeps its tokens in the desktop's keyring (GNOME Keyring, KWallet)
through ``secretstorage``, and the cache file holds no token. These tests replace
``secretstorage`` with a fake of the keyring's default collection, so they run on any platform
and never touch the real keyring, and so they can lock the keyring and answer its unlock prompt.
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


class _SecretStorageError(Exception):
    """Stands in for ``secretstorage.SecretStorageException``."""


class _ServiceNotAvailable(_SecretStorageError):
    """Stands in for ``secretstorage.SecretServiceNotAvailableException``."""


class _Locked(_SecretStorageError):
    """Stands in for ``secretstorage.LockedException``."""


class _Keyring:
    """The Secret Service's default collection, as ``secretstorage`` shows it.

    Attributes:
        available: False when no Secret Service answers on the session bus.
        locked: Whether the collection is locked.
        unlock_answer: What the person does with the unlock prompt.
        unlock_requests: How many times the unlock prompt was shown.
        items: The stored items: their attributes, label and secret.
        locks_after_check: Lock the collection right after it reports whether it is locked,
            as when the person locks it in that moment.
    """

    def __init__(self) -> None:
        self.available = True
        self.locked = False
        self.locks_after_check = False
        self.unlock_answer: Literal["accept", "dismiss", "ignore"] = "accept"
        self.unlock_requests = 0
        self.items: list[_Item] = []

    def secrets(self) -> list[str]:
        """Return every stored secret, as text."""
        return [item.secret.decode("utf-8") for item in self.items]


class _Item:
    """A keyring item, as ``secretstorage.Item`` shows it."""

    def __init__(self, keyring: _Keyring, label: str, attributes: dict[str, str], secret: bytes):
        self._keyring = keyring
        self.label = label
        self.attributes = dict(attributes)
        self.secret = secret

    def get_secret(self) -> bytes:
        """Return the secret; a locked collection refuses, as the real one does."""
        if self._keyring.locked:
            raise _Locked("Item is locked!")
        return self.secret

    def delete(self) -> None:
        """Remove the item from the keyring."""
        self._keyring.items.remove(self)


class _Collection:
    """The default collection, as ``secretstorage.Collection`` shows it."""

    def __init__(self, keyring: _Keyring) -> None:
        self._keyring = keyring

    def is_locked(self) -> bool:
        locked = self._keyring.locked
        if self._keyring.locks_after_check:
            self._keyring.locked = True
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
        for item in list(self._keyring.items):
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
        item = _Item(self._keyring, label, attributes, secret)
        self._keyring.items.append(item)
        return item


class _Connection:
    """A session bus connection; only closing it matters here."""

    def close(self) -> None:
        pass


def _fake_secretstorage(keyring: _Keyring) -> types.ModuleType:
    """Build a ``secretstorage`` module whose default collection is ``keyring``."""

    def dbus_init() -> _Connection:
        if not keyring.available:
            raise _ServiceNotAvailable("Environment variable DBUS_SESSION_BUS_ADDRESS is unset")
        return _Connection()

    module = types.ModuleType("secretstorage")
    module.SecretStorageException = _SecretStorageError  # type: ignore[attr-defined]
    module.SecretServiceNotAvailableException = _ServiceNotAvailable  # type: ignore[attr-defined]
    module.LockedException = _Locked  # type: ignore[attr-defined]
    module.dbus_init = dbus_init  # type: ignore[attr-defined]
    module.get_default_collection = lambda connection: _Collection(keyring)  # type: ignore[attr-defined]
    return module


@pytest.fixture
def keyring(monkeypatch: pytest.MonkeyPatch) -> _Keyring:
    """Behave as on Linux, with a fake keyring, in a process with no disk cache open yet.

    Returns:
        The keyring the disk caches use.
    """
    store = _Keyring()
    monkeypatch.setitem(sys.modules, "secretstorage", _fake_secretstorage(store))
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
