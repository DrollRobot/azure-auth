"""Integration tests for the Linux disk cache, against the real Secret Service keyring.

These write items to the keyring of the person running them (GNOME Keyring or KWallet), each
named after a cache file in the test's temporary folder, and delete them afterwards. They run
only when the keyring is reachable and already unlocked, so they never show an unlock prompt;
elsewhere, CI included, they skip. The locked keyring and its prompt are covered with a fake
keyring in ``tests/unit/test_secret_service_cache.py``.
"""

from __future__ import annotations

import contextlib
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import msal
import pytest

from azure_auth import delete_cache
from azure_auth.auth.cache import build_cache

_ACCESS_TOKEN = "access-token-that-must-stay-in-the-keyring"
_CREDENTIAL = msal.TokenCache.CredentialType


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
        found = [
            item.get_attributes().get("cache_file", "")
            for item in collection.search_items({"application": "azure-auth"})
        ]
    return [name for name in found if name.startswith(str(folder.resolve()))]


@pytest.fixture
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A folder for cache files, whose keyring items are deleted after the test.

    Starts as a new process would, with no disk cache open.
    """
    monkeypatch.setattr("azure_auth.auth.cache._disk_caches", {})
    yield tmp_path
    import secretstorage

    with contextlib.closing(secretstorage.dbus_init()) as connection:
        collection = secretstorage.get_default_collection(connection)
        for item in list(collection.search_items({"application": "azure-auth"})):
            if item.get_attributes().get("cache_file", "").startswith(str(tmp_path.resolve())):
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
