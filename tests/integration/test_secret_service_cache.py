"""Integration tests for the Linux disk cache, against the real Secret Service keyring.

These write items to the keyring of the person running them (GNOME Keyring or KWallet), each
named after a cache file in the test's temporary folder, and delete them afterwards. They run
only when the keyring is reachable and already unlocked, so they never show an unlock prompt;
elsewhere, CI included, they skip. The locked keyring and its prompt are covered with a fake
keyring in ``tests/unit/test_secret_service_cache.py``.
"""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING

import msal
import pytest

from azure_auth import delete_cache
from azure_auth.auth.cache import build_cache

if TYPE_CHECKING:
    from secretstorage import Collection, Item

_ACCESS_TOKEN = "access-token-that-must-stay-in-the-keyring"
_CREDENTIAL = msal.TokenCache.CredentialType
# How many times to list the keyring's items while another worker's vanish mid-listing.
_LISTING_ATTEMPTS = 5


def _unlocked_keyring() -> str | None:
    """Say why the real keyring cannot be used without a prompt, or None when it can.

    Returns:
        The reason to skip, or None.
    """
    if not sys.platform.startswith("linux"):
        return "the Secret Service keyring is only used on Linux"
    try:
        import secretstorage
    except ImportError:
        return "the disk-cache extra (secretstorage) is not installed"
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


def _items_in(collection: Collection, folder: Path) -> list[Item]:
    """Return the real keyring's items for the cache files under a folder.

    The keyring is shared: under xdist another worker deletes its own items while this one
    lists, and secretstorage reads each item it lists, so an item can vanish between the
    search and the read (``ItemNotFoundException``). The listing is then taken again.

    Args:
        collection: The default collection.
        folder: The folder.

    Returns:
        The items whose ``cache_file`` attribute is under the folder.

    Raises:
        secretstorage.ItemNotFoundException: If items kept vanishing for every attempt.
    """
    import secretstorage

    prefix = str(folder.resolve()) + os.sep
    for attempt in range(_LISTING_ATTEMPTS):
        try:
            return [
                item
                for item in collection.search_items({"application": "azure-auth"})
                if item.get_attributes().get("cache_file", "").startswith(prefix)
            ]
        except secretstorage.ItemNotFoundException:
            if attempt == _LISTING_ATTEMPTS - 1:
                raise
    return []  # Not reached: the last attempt returns or raises.


def _items_under(folder: Path) -> list[str]:
    """Return the cache files under a folder that have an item in the real keyring.

    Args:
        folder: The folder.

    Returns:
        The ``cache_file`` attribute of each such item.
    """
    import secretstorage

    with contextlib.closing(secretstorage.dbus_init()) as connection:
        collection = secretstorage.get_default_collection(connection)
        return [item.get_attributes()["cache_file"] for item in _items_in(collection, folder)]


@pytest.fixture
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A folder for cache files, whose keyring items are deleted after the test.

    Starts as a new process would, with no disk cache open. Only this test's items are
    deleted: another worker's, listed alongside, are left to that worker.
    """
    monkeypatch.setattr("azure_auth.auth.cache._disk_caches", {})
    yield tmp_path
    import secretstorage

    with contextlib.closing(secretstorage.dbus_init()) as connection:
        collection = secretstorage.get_default_collection(connection)
        for item in _items_in(collection, tmp_path):
            item.delete()


@pytest.fixture
def restart(monkeypatch: pytest.MonkeyPatch) -> Callable[[], None]:
    """Return a function that forgets the open disk caches, as a restart would."""
    return lambda: monkeypatch.setattr("azure_auth.auth.cache._disk_caches", {})


def _event(token: str) -> dict[str, object]:
    """Build the event an MSAL cache records after a token response."""
    return {
        "client_id": "app",
        "scope": ["https://graph.microsoft.com/.default"],
        "token_endpoint": "https://login.microsoftonline.com/tenant/oauth2/v2.0/token",
        "response": {"access_token": token, "expires_in": 3600, "token_type": "Bearer"},
    }


def _tokens(path: Path) -> list[str]:
    """Read the access tokens a cache holds, as a new process would."""
    found = build_cache("disk", path).search(_CREDENTIAL.ACCESS_TOKEN, query={"client_id": "app"})
    return sorted(entry["secret"] for entry in found)


def test_tokens_survive_a_restart_and_the_file_holds_none(
    folder: Path, restart: Callable[[], None]
) -> None:
    path = folder / "nested" / "cache.bin"
    first = build_cache("disk", path, keyring_unlock_prompt=False)
    first.add(_event(_ACCESS_TOKEN))
    first.flush()

    restart()

    assert _tokens(path) == [_ACCESS_TOKEN]
    assert _ACCESS_TOKEN.encode("ascii") not in path.read_bytes()
    assert _items_under(folder) == [str(path.resolve())]


def test_deleting_the_cache_removes_its_keyring_item(
    folder: Path, restart: Callable[[], None]
) -> None:
    path = folder / "cache.bin"
    cache = build_cache("disk", path, keyring_unlock_prompt=False)
    cache.add(_event(_ACCESS_TOKEN))
    cache.flush()

    delete_cache(path, keyring_unlock_prompt=False)
    restart()

    assert _items_under(folder) == []
    assert not path.exists()
