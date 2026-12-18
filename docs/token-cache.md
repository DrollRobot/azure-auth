# Token cache

| `cache=` | Behaviour |
|---|---|
| `"memory"` (default) | Tokens are kept in memory, and lost when the process exits. |
| `"disk"` | Tokens are kept encrypted: in the cache file with DPAPI on Windows, in the Keychain on macOS, and in the desktop's keyring on Linux. |

```python
auth = AuthContext("contoso.com", username="admin@contoso.com", cache="disk")
```

A disk cache is most useful for [interactive sign-in](interactive-sign-in.md) and
[GDAP](gdap.md): it saves the refresh token, so later runs sign in without a prompt. An app
sign-in can get a new token at any time without a user, so a disk cache only saves one
request. A managed identity gets nothing from it: its endpoint is on the host.

There is no unencrypted disk cache. If the tokens can't be encrypted, such as on Linux without
the `disk-cache` extra or without a keyring, `cache="disk"` raises
`CacheEncryptionUnavailable`. It never writes plain text, and never switches to the memory
cache without telling you.

## Linux: the disk-cache extra and the keyring

On Linux, the tokens are kept in the desktop's keyring (GNOME Keyring or KWallet), through the
Secret Service. The keyring encrypts what it stores, unless it has no password ([see
below](#a-keyring-that-stores-secrets-unencrypted)). It is unlocked when you log in to the
desktop. The cache file holds no token.

`cache="disk"` on Linux needs the `disk-cache` extra. It installs `secretstorage`, which is pure
Python, so no system packages are needed:

```bash
uv add git+https://github.com/DrollRobot/azure-auth.git --extra disk-cache
```

On Windows and macOS the extra installs nothing. A package that offers `cache="disk"` to its
users can declare `azure-auth[disk-cache]` on every platform.

Without the extra, `cache="disk"` raises `CacheEncryptionUnavailable`, and the message names
the extra. It raises the same error when no keyring answers. That is usual over SSH, in
containers and in Flatpak sandboxes.

### A keyring that stores secrets unencrypted

GNOME Keyring keeps a keyring that has no password, or an empty one, as a plain-text file in
`$XDG_DATA_HOME/keyrings` (by default `~/.local/share/keyrings`). Every secret in it is on disk
unencrypted. When the default keyring is one, `cache="disk"` raises
`CacheEncryptionUnavailable` and keeps no token there. To fix it, give the keyring a password,
for example in Passwords and Keys (Seahorse), or make an encrypted keyring the default. Or use
`cache="memory"`.

The check is made when the context is created and each time the cache reads or writes the
keyring, since the default keyring can change while the process runs. `delete_cache()` is not
refused for this: deleting takes the tokens out of such a keyring, and writes nothing to it.

The check is best effort. It looks for GNOME Keyring's file, and a keyring with no file is
used as before. That is the case for:

- keyrings that GNOME Keyring does not keep, such as those of KWallet and KeePassXC;
- a process whose `HOME` or `XDG_DATA_HOME` differs from the keyring daemon's, such as one in
  a Flatpak terminal. It finds no file, and uses the keyring without checking it.

And when GNOME Keyring makes a keyring while a file of the same name is there but could not
be loaded, it saves the new keyring under another name (`login_1.keyring`) until it restarts.
Until then the check reads the old file.

The cache is saved in the keyring as a single line, since a line break in a secret makes a
plain-text GNOME keyring unreadable.

### A locked keyring

When the keyring is locked, the context shows the desktop's unlock prompt. It checks when the
context is created, and each time the cache reads or writes the keyring. If the person
dismisses the prompt, or doesn't answer it within 120 seconds, the context raises
`KeyringLocked`. `KeyringLocked` is a subclass of `CacheEncryptionUnavailable`.

To handle a locked keyring yourself, pass `keyring_unlock_prompt=False`. The context then
raises `KeyringLocked` without showing a prompt:

```python
from azure_auth import AuthContext, KeyringLocked

try:
    auth = AuthContext(
        "contoso.com", username="admin@contoso.com", cache="disk", keyring_unlock_prompt=False
    )
except KeyringLocked:
    auth = AuthContext("contoso.com", username="admin@contoso.com")  # memory cache
```

Contexts in one process that use the same cache file share one cache object, so they must pass
the same `keyring_unlock_prompt`. A context that passes the other value raises `ValueError`.
The setting is kept in memory only, so each process sets its own. On Windows and macOS,
`keyring_unlock_prompt` changes nothing.

## Where the file lives

By default, the file is in the user's cache folder. `cache_path=` sets another location.
Contexts in one process that use the same file share one cache, and their threads can use it at
the same time.

```python
from pathlib import Path

auth = AuthContext(
    "contoso.com",
    username="admin@contoso.com",
    cache="disk",
    cache_path=Path.home() / ".cache" / "my-tool" / "msal.bin",
)
```

## When the file is written

New tokens go into the cache in memory. The file is written only by `flush_cache()`, by
`await auth.aio.close()`, and when the process exits. Each write encrypts the whole file, and a
run across many tenants changes the cache thousands of times, so writing on every change would
be slow.

If the process could be killed before it exits normally, call `flush_cache()` after anything
you don't want to lose, such as a browser sign-in or each batch of work:

```python
async with GraphClient(auth, scopes=["User.Read.All"]) as graph:
    await graph.login()
auth.flush_cache()

for batch in batches:
    await process(batch)
    await auth.aio.flush_cache()  # the same, from async code
```

Contexts from `get_tenant_context()` share the cache, so one call writes every tenant's tokens.
A killed process loses only the tokens since the last write. The next run gets them again
without a prompt, using the refresh token in the file.

On Windows, each write creates a new file next to the old one, then renames it over the old
one. A process stopped in the middle of a write leaves the old file intact. An older azure-auth
could leave an empty cache file in that case; an empty file raises `CacheFileEmpty` with its
path. Delete the file and sign in again.

## A reminder shortcut (Windows)

The disk cache holds a refresh token, in a folder you rarely open, so it is easy to forget.
`cache_reminder=` puts a shortcut to that folder somewhere you will see it:

```python
auth = AuthContext(
    "contoso.com", username="admin@contoso.com", cache="disk", cache_reminder="~/Desktop"
)
```

A path ending in `.url` is used as the shortcut's file name. Any other path is treated as a
folder, and the shortcut is saved in it as `AZURE-AUTH_MSAL_CACHE_DELETEME.url`. Missing
folders are created. The shortcut is written again each time a context is created, so it
always points at the current cache. The shortcut holds only a path, so it is safe in a synced
folder such as a Desktop; the cache file itself is not.

## Deleting the cache (Windows and Linux)

When you no longer need the sign-in, `delete_cache()` deletes the cache:

```python
from azure_auth import delete_cache

delete_cache()  # the default cache
delete_cache(cache_path)  # a cache_path= cache
```

It empties the cache before deleting it, so no token is left even if the delete fails. On
Linux it deletes the keyring item and then the file. It also removes the cache's tokens from
contexts in this process, so none of them writes the tokens back. It does not cover:

- Another process using the cache. That process writes its tokens back at its next write. Stop
  it first.
- Access tokens a context already has in memory. The context keeps them until they expire.

On Linux, pass `delete_cache()` the same `keyring_unlock_prompt` as the contexts in the process
that use the cache.

The reminder is Windows only, because only on Windows does the file hold the tokens. On macOS
and Linux, `cache_reminder=` raises `ValueError`. On macOS the tokens are in the Keychain, which
`delete_cache()` does not reach, so it raises `NotImplementedError`.
