# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.15.0] - 2026-12-23 - Username-only sign-in, Linux disk cache, GDAP fallback

### Added

- `cache="disk"` and `delete_cache()` work on Linux, keeping the tokens in the desktop's
  keyring. Install the `disk-cache` extra (`azure-auth[disk-cache]`) to use them.
- `AuthContext(keyring_unlock_prompt=False)` raises the new `KeyringLocked` instead of showing
  the keyring's unlock prompt (Linux).
- `scripts/tpm_entra_certificate.py` creates and manages app sign-in certificates on Linux,
  like `TPMEntraCertificate.ps1` on Windows, with the private key in the TPM or the keyring.
  Sign-in with a key in a Linux TPM is not supported yet.
- `get_tenant_context(tenant, username=...)` signs in with that customer account where Entra
  refuses the GDAP sign-in. `username_for(client)` and `partner_error_for(client)` tell which
  account each client uses and why. `login_all(*clients)` signs every client in with one
  account. When both accounts fail, `AuthError.partner_error` holds the partner's error.
- `AuthContext(lookup_timeout=...)` sets how long each tenant lookup the context runs waits
  for a sign-in host, including those of `get_tenant_context()`.

### Changed

- `AuthContext(username=...)` and `get_tenant_context(username=...)` no longer need a tenant
  for a user sign-in: they find it from the username. `Tenant.lookup_user()` runs the same
  lookup on its own. A personal Microsoft account address signs in at the personal-account
  tenant.
- **Breaking:** a tenant lookup no longer asks the China sign-in host unless China is named, in
  `cloud`, `clouds=` or `lookup_clouds=`, so a network that cannot reach it no longer waits for
  the timeout. A name that is a tenant in China and in another cloud now finds the other
  cloud's tenant instead of raising `AmbiguousTenant`.
- A tenant lookup waits up to 10 seconds for a sign-in host, not 30.
- A GDAP customer context signs the partner in again when the customer tenant refuses the
  partner's token because the partner has no sign-in for that client id, signed in too long
  ago for Conditional Access, or has a saved sign-in that no longer works.
- The Windows certificate script is now `TPMEntraCertificate.ps1`, and also lists, exports and
  removes certificates. Run `TPMEntraCertificate.ps1 -New` where you ran
  `New-TPMEntraCertificate.ps1`.
- On Linux, a disk cache written by an earlier version, through PyGObject, is not read. Sign
  in again.

### Security

- On Linux, `cache="disk"` refuses a default keyring that has no password, which stores
  secrets unencrypted on disk. Earlier versions could keep the tokens in such a keyring, in
  plain text. Items written by 0.14.0 and earlier stay in the keyring: delete them by hand, for
  example in Passwords and Keys.

## [0.14.0] - 2026-11-27 - Disk cache reminder and delete_cache()

### Added

- `AuthContext(cache_reminder=)`: a shortcut to the disk cache's folder (Windows).
- `delete_cache()` deletes the disk cache (Windows).

## [0.13.1] - 2026-11-23 - Any Python 3.11

### Fixed

- Installs on any Python 3.11 again.

## [0.13.0] - 2026-11-19 - Broker extra on Python 3.15

### Changed

- **Breaking:** requires Python 3.11.18 or newer.

### Fixed

- `azure-auth[broker]` installs on Python 3.15, without the broker runtime.

## [0.12.0] - 2026-11-05 - Managed identity as an app credential

### Added

- App sign-in with the host's managed identity as the credential:
  `AuthContext(tenant, client_id=, managed_identity_client_id=)`.

## [0.11.0] - 2026-11-04 - Managed identity

### Added

- Managed identity sign-in on Azure hosts: `AuthContext(tenant, managed_identity=True)`,
  with `cloud=` in place of `tenant`, and `ManagedIdentityUnavailable`.

## [0.10.0] - 2026-10-29 - httpx2 and own exceptions

### Changed

- **Breaking:** `httpx2` replaces `httpx`; `transport=` takes an `httpx2` transport. TLS is
  checked against the OS trust store.
- **Breaking:** Network failures raise `NetworkError` and Key Vault errors `KeyVaultError`,
  never `httpx2`, `requests` or Azure SDK exceptions.

## [0.9.1] - 2026-10-28 - Single consent screen

### Fixed

- `login(fresh=True)` no longer shows the consent screen a second time.

## [0.9.0] - 2026-10-28 - Consent on request

### Added

- `login(consent=True)` makes Entra show its consent screen again, cached token or not.

## [0.8.0] - 2026-10-26 - Resilient tenant lookup

### Added

- `login(reauthenticate=True)` makes Entra ask for the password and MFA again, cached token
  or not.
- Errors from Entra carry its `error`, `error_codes`, `suberror`, `correlation_id`,
  `trace_id` and `claims` as fields.

### Fixed

- `Tenant.lookup()` no longer fails when a sign-in host is unreachable or times out, the host
  is skipped with a warning. Hosts are now queried in parallel. Added option `clouds=` on the
  lookup or `lookup_clouds=` on a context to save unnecessary queries.
- A process killed while writing the disk cache no longer leaves a 0-byte file (Windows). The
  cache is written on `flush_cache()`, `await auth.aio.close()` and exit, not on every MSAL
  change, and a 0-byte file raises `CacheFileEmpty`.

## [0.7.0] - 2026-10-22 - Sign-in check

### Added

- Signing in can now confirm that Entra will still issue a token, instead of trusting the one
  in the cache.

## [0.6.1] - 2026-10-19 - Thread-safe disk cache

### Fixed

- Threads sharing a disk cache no longer time out waiting for the cache file, or lose each
  other's tokens.

## [0.6.0] - 2026-10-19 - Callback before browser sign-in

### Added

- A context can run a function of yours right before each browser sign-in window opens, such
  as one that opens the page holding the account's password. It does not run when the cache
  or the broker answers.

## [0.5.1] - 2026-10-18 - Broker error reasons

### Fixed

- Windows broker errors now say why Entra refused the sign-in. As a result, the broker's debug
  log now includes the user's name.

## [0.5.0] - 2026-10-18 - Graph consent check, choice of browser

### Added

- Browser sign-ins can use a browser other than the system default, such as a particular
  Edge profile.
- Before asking for Graph scopes, a client checks what the tenant has already granted. In a
  GDAP customer tenant a missing scope now fails at once, naming what is granted and what is
  missing.
- An opt-in setting lets the application grant itself a missing Graph scope in a GDAP customer
  tenant, where that tenant already allows it to manage its own grants.

### Changed

- **Breaking:** several classes, methods and arguments are renamed, so that each thing has one
  name.

## [0.4.1] - 2026-10-16 - Broker fix for GDAP customers

### Fixed

- Through the Windows broker, an Exchange token from a GDAP customer tenant made every later
  silent token request fail with "No cached token", in every tenant.

## [0.4.0] - 2026-10-15 - Exchange REST reads, tenant object

### Added

- Support for the Exchange Online REST endpoints behind the `Get-EXO*` cmdlets.

### Changed

- **Breaking:** the tenant's ID, cloud and domain name are kept together in one tenant
  object. To choose a cloud, pass a tenant built for that cloud instead of a separate cloud
  setting.
- **Breaking:** GDAP customers are listed with their display names, and everything else Graph
  says about them, in place of their tenant IDs alone.
- Continuous access evaluation is on. Graph and Exchange can now cut off a user within
  minutes of the account being disabled, the password changed or a sign-out forced, instead
  of when the token expires; the clients recover on their own when the user is still allowed.
  Their tokens live longer between renewals.

### Fixed

- When Exchange refuses a cmdlet, the error now says the account may lack the role for it,
  not only that the name may be wrong.

## [0.3.0] - 2026-10-08 - Key Vault client, tenant held by ID

### Added

- Key Vault client, for reading secrets.

### Changed

- AuthContext's tenant ID is always the tenant's GUID, even when it was initialized with a
  domain name.
- Switching to another tenant accepts a domain name as well as a GUID.

### Fixed

- Azure SDK clients failed with a sign-in error when the context was created with a domain
  name.
- Closing the Windows broker's sign-in window opened a browser instead of cancelling.
- A forced sign-in could finish without showing the account picker.

## [0.2.0] - 2026-09-29 - every Microsoft cloud, Exchange validated

### Added

- Validated with a delegated user sign-in: the Exchange Online and Security & Compliance
  clients, and their blocking versions.
- Every Microsoft cloud: Commercial (with GCC), US Government GCC High and DoD, and China.
  The tenant's cloud is found automatically, and every client uses that cloud's services;
  naming the cloud skips the lookup. Signing in has only been tried in the commercial cloud.
- Look up any tenant by domain name or ID, without signing in: its ID, its cloud, and
  whether it is a GCC tenant.

### Changed

- Runs on Python 3.11 and newer, not only 3.14.
- A failed Exchange or Security & Compliance cmdlet now says which cmdlet failed and why,
  in the service's own words, and cmdlet warnings are collected from wherever the service
  puts them.

### Removed

- The API version option of the Exchange and Security & Compliance clients. Only one
  version answers cmdlets, so there was nothing to choose.
- The option to point sign-in at another host, and the commercial resource URL constants.
  Choosing the cloud replaces both.

### Fixed

- An unknown Exchange cmdlet surfaced as a transport error instead of a failed request.
  Every failed request now reports its status, even when its body cannot be read.

## [0.1.0] - 2026-09-25 - initial release

### Added

- Interactive delegated user browser sign-in to Microsoft Graph on Windows. Validated
  features: asynchronous clients, memory and disk cache.

Also included, but not yet verified: application sign-in with a secret or certificate, the
Windows broker, clients for Azure Resource Manager, Exchange Online, Security & Compliance
and Key Vault, blocking versions of every client, and GDAP access to managed tenants.

[Unreleased]: https://github.com/DrollRobot/azure-auth/compare/v0.15.0...HEAD
[0.15.0]: https://github.com/DrollRobot/azure-auth/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/DrollRobot/azure-auth/compare/v0.13.1...v0.14.0
[0.13.1]: https://github.com/DrollRobot/azure-auth/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/DrollRobot/azure-auth/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/DrollRobot/azure-auth/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/DrollRobot/azure-auth/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/DrollRobot/azure-auth/compare/v0.9.1...v0.10.0
[0.9.1]: https://github.com/DrollRobot/azure-auth/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/DrollRobot/azure-auth/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/DrollRobot/azure-auth/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/DrollRobot/azure-auth/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/DrollRobot/azure-auth/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/DrollRobot/azure-auth/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/DrollRobot/azure-auth/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/DrollRobot/azure-auth/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/DrollRobot/azure-auth/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/DrollRobot/azure-auth/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/DrollRobot/azure-auth/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/DrollRobot/azure-auth/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/DrollRobot/azure-auth/releases/tag/v0.1.0
