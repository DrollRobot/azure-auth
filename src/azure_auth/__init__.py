"""Authentication helpers and thin clients for Microsoft cloud services.

Create one :class:`AuthContext`, hand it to the client for the resource you need, and make
requests; the client takes care of tokens. The clients exported here are asynchronous.
Blocking versions with the same names live in :mod:`azure_auth.sync`.

A context works in whichever Microsoft cloud its tenant lives in, found by looking the tenant
up (:class:`Tenant`); the clouds are in :mod:`azure_auth.clouds`.

Example:
    >>> from azure_auth import AuthContext, GraphClient
    >>> auth = AuthContext("contoso.com", username="admin@contoso.com")  # doctest: +SKIP
    >>> graph = GraphClient(auth, scopes=["User.Read.All"])  # doctest: +SKIP
    >>> graph.client_id  # doctest: +SKIP
    '14d82eec-204b-4c2f-b7e8-296a70dab67e'
"""

from __future__ import annotations

from azure_auth.auth import (
    AccountSelectionRequired,
    AmbiguousTenant,
    AsyncAuthContext,
    AuthContext,
    AuthError,
    BrokerUnavailable,
    CacheEncryptionUnavailable,
    CacheFileEmpty,
    CertificateUnavailable,
    ConsentRequired,
    InteractionRequired,
    KeyringLocked,
    ManagedIdentityUnavailable,
    Tenant,
    TenantNotFound,
    delete_cache,
)
from azure_auth.clients import (
    ArmClient,
    ArmError,
    ExchangeClient,
    GraphClient,
    GraphError,
    InvokeCommandError,
    IppsClient,
    KeyVaultError,
    ResourceError,
)
from azure_auth.clouds import Cloud
from azure_auth.errors import NetworkError

__all__ = [
    "AccountSelectionRequired",
    "AmbiguousTenant",
    "ArmClient",
    "ArmError",
    "AsyncAuthContext",
    "AuthContext",
    "AuthError",
    "BrokerUnavailable",
    "CacheEncryptionUnavailable",
    "CacheFileEmpty",
    "CertificateUnavailable",
    "Cloud",
    "ConsentRequired",
    "ExchangeClient",
    "GraphClient",
    "GraphError",
    "InteractionRequired",
    "InvokeCommandError",
    "IppsClient",
    "KeyVaultError",
    "KeyringLocked",
    "ManagedIdentityUnavailable",
    "NetworkError",
    "ResourceError",
    "Tenant",
    "TenantNotFound",
    "delete_cache",
]
