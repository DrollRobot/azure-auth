"""Token acquisition: the context, the tenant, credentials, cache and errors."""

from __future__ import annotations

from azure_auth.auth.cache import delete_cache
from azure_auth.auth.context import AsyncAuthContext, AuthContext
from azure_auth.auth.errors import (
    AccountSelectionRequired,
    AmbiguousTenant,
    AuthError,
    BrokerUnavailable,
    CacheEncryptionUnavailable,
    CacheFileEmpty,
    CertificateUnavailable,
    ConsentRequired,
    InteractionRequired,
    KeyringLocked,
    ManagedIdentityUnavailable,
    TenantNotFound,
)
from azure_auth.auth.tenant import Tenant

__all__ = [
    "AccountSelectionRequired",
    "AmbiguousTenant",
    "AsyncAuthContext",
    "AuthContext",
    "AuthError",
    "BrokerUnavailable",
    "CacheEncryptionUnavailable",
    "CacheFileEmpty",
    "CertificateUnavailable",
    "ConsentRequired",
    "InteractionRequired",
    "KeyringLocked",
    "ManagedIdentityUnavailable",
    "Tenant",
    "TenantNotFound",
    "delete_cache",
]
