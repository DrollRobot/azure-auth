# Find the tenant from the username

Date: 2026-12-18

## Intent

A user sign-in needs a tenant and a username today:
`AuthContext("contoso.com", username="admin@contoso.com")`. Consumers ask a person for both.
The username already tells Microsoft which tenant and cloud the account is in, so the tenant is
a second value the person types for no reason.

This feature makes `username` the only required argument of a user sign-in. When no tenant is
given, the context finds the tenant and its cloud from the username. A consumer that already
knows the tenant can still give it, and the context then makes fewer requests:

| Given | Requests before sign-in |
|-------|-------------------------|
| `username` only | user lookup, then one tenant lookup |
| `username` and a tenant GUID or domain name | one tenant lookup (today's behavior) |
| `username` and `Tenant(guid, cloud)` | none (today's behavior) |

The same applies to a customer context: `get_tenant_context()` takes a customer tenant, a
customer account (`username=`), or both. A GDAP consumer can then give only the partner account
and the customer account.

## Terms

- **Tenant lookup** (in `GLOSSARY.md`): the request `Tenant.lookup()` makes today,
  `https://<sign-in host>/<GUID or domain>/v2.0/.well-known/openid-configuration`. It returns
  the tenant's GUID and its cloud, and tells GCC High from DoD by `msgraph_host`.
- **User lookup** (new): `GET https://<sign-in host>/common/userrealm/<username>?api-version=2.1`.
  Unauthenticated. It returns facts about the account's domain, not a tenant GUID. Add this term
  to `GLOSSARY.md`.

## What the user lookup returns

Measured 2026-12-18 against the commercial, US government and China sign-in hosts:

- Every host answered for every username. Each reply named the account's correct cloud in
  `cloud_instance_name`, also when the host was not in the account's cloud. The China host
  answered `"NameSpaceType": "Unknown"` for a US government account (`army.mil`).
- Only the host of the account's own cloud resolves the domain and sets `ConsumerDomain`. A
  host outside it answers `"NameSpaceType": "CloudFederated"`, with the username's domain as
  typed and no `ConsumerDomain`: the US government host gave `foo.microsoft.com` and
  `gmail.com` (found by the live tests while building). So the user lookup takes the first
  reply that is not `CloudFederated`, and a `CloudFederated` reply only when no host in the
  account's cloud was asked.
- `DomainName` is a domain that the account's tenant has verified. For a normal UPN it is the
  text after the `@`. For an unverified subdomain it is the verified parent:
  `nobody@foo.microsoft.com` gave `microsoft.com`. A tenant lookup of `foo.microsoft.com`
  itself fails with `invalid_tenant`.
- `cloud_instance_name` values: `microsoftonline.com` (commercial), `microsoftonline.us` (GCC
  High and DoD both), `partner.microsoftonline.cn` (China).
- A personal Microsoft account (`gmail.com`, `outlook.com`) gives `"ConsumerDomain": true` and
  `DomainName: live.com`. A tenant lookup of `live.com` gives tenant `9cd80435-...`, which is not
  the account's tenant. The user's test with a personal account showed `idp` and
  `home_account_id` both naming `9188040d-6c67-4c5b-b112-36a304b66dad`, Microsoft's
  personal-account tenant.

Microsoft does not document the user lookup. MSAL calls it internally.

## Goals

- `AuthContext(username="admin@contoso.com")` signs in with no tenant given, in any cloud the
  context's lookup clouds cover.
- `get_tenant_context(username="admin@customer.com")` makes a customer context with no tenant
  given.
- A UPN in any verified domain of its tenant works, not only the primary domain. So does an
  address in an unverified subdomain of a verified domain.
- A personal Microsoft account signs in at the personal-account tenant.
- Giving a tenant keeps today's behavior and today's number of requests.

## Non-goals

- App flows and managed identities. They have no username. Their `tenant` / `cloud` rules stay
  as they are.
- Finding a tenant where an account is a guest. A personal account that works in a training
  tenant (the user's own case) still needs that tenant given: nothing in the username or the
  lookups names it.
- Signing in at the `organizations` address. `Tenant("organizations", cloud)` keeps working as
  today, but this feature does not use it.

## Anti-goals

- Asking the China sign-in host when the consumer did not name China. The user lookup asks the
  same clouds the tenant lookup asks: `lookup_clouds` when given, else commercial and US
  government. See the memory note `china-host-not-asked-by-default`.
- A user sign-in that waits for a host that is slow or does not answer, when another host has
  already given a complete reply.

## Approaches considered

1. **Take the domain from the username and run the tenant lookup.** One request, the same as
   today with a domain name. Fails for an address in an unverified subdomain, and for a personal
   address it finds an unrelated tenant (`gmail.com` gives `9cd80435-...`).
2. **Sign in at the `organizations` address and read the tenant from the token.** No lookup.
   The cloud must be known before sign-in, the tenant GUID is known only after the first token,
   and the token does not tell GCC High from DoD.
3. **User lookup to the lookup clouds, then a tenant lookup of `DomainName` (chosen by the
   user).** Two requests, one after the other. Handles every verified domain, unverified
   subdomains and personal accounts, and gives the GUID and the exact cloud before sign-in.

## Design

### AuthContext with no tenant

`tenant` becomes optional for a user flow (a `username` and no credential). When it is not
given, the constructor:

1. Sends the user lookup for `username` to the same sign-in hosts the tenant lookup asks
   (`_lookup_clouds` in `tenant.py`: `lookup_clouds`, else commercial and US government), at
   the same time.
2. Takes the first **complete** reply: `NameSpaceType` is not `Unknown` or `CloudFederated`,
   and `DomainName` is present. It does not wait for the other hosts. When every host
   answered and each reply that names a domain is `CloudFederated`, it takes that domain. When
   a host could not be reached or answered something unexpected, that host may be the
   account's, so the lookup raises `NetworkError` or `AuthError` instead.
3. If the reply has `"ConsumerDomain": true`, uses
   `Tenant("9188040d-6c67-4c5b-b112-36a304b66dad", COMMERCIAL)` and makes no tenant lookup.
4. Otherwise passes `DomainName` to the existing tenant lookup, exactly as if the consumer had
   given it as `tenant=`. The user lookup's only job is to turn the username into a domain name
   the tenant lookup knows. Its `cloud_instance_name` is not used.

The resulting `Tenant` is the context's `tenant`, the same as if the consumer had given it.

App flows and managed identities still require `tenant` (or `cloud` for a managed identity).
The `ValueError` for a missing tenant names the flow.

### get_tenant_context with no tenant

`tenant` becomes optional when `username` is given. `ValueError` when neither is given. With
`username` only, the user lookup gives the domain name, and the customer tenant is looked up
from it by the existing `_look_up(name, cloud)`, as a customer tenant given by domain name is
today. `cloud=` works as it does today.

A customer account that the user lookup marks as personal (`ConsumerDomain: true`) raises
`ValueError`, saying to give the customer tenant. GDAP cannot reach the personal-account
tenant, and a personal account used in a customer tenant is a guest there, which the username
does not name.

### Errors

- All hosts that answered gave `Unknown`, or no complete reply: `TenantNotFound`, saying no
  tenant was found for the username and that the consumer can give `tenant=`.
- No complete reply and at least one host could not be reached: `NetworkError`, as the tenant
  lookup raises today.
- A reply in a shape the package does not expect (the endpoint is undocumented): `AuthError`,
  saying to give `tenant=`.
- The tenant lookup of `DomainName` raises what it raises today.

### Public API

- A classmethod next to `Tenant.lookup()`, for example `Tenant.lookup_user(username, *,
  clouds=None, timeout=DEFAULT_LOOKUP_TIMEOUT, transport=None)`, that runs steps 1 to 4. Consumers can call it
  to check an account's tenant before signing in, as they call `Tenant.lookup()` today.
- `AuthContext.__init__` and `get_tenant_context()` call it.

### Documentation

- `docs/getting-started.md`: the first example uses `username` only.
- `docs/clouds.md`: how the tenant is found from the username, and how giving a tenant or a
  `Tenant` saves requests.
- `docs/gdap.md`: a customer context from the customer account only.
- Docstrings of `AuthContext`, `get_tenant_context` and the new classmethod.
- `GLOSSARY.md`: add **User lookup**.
- `CHANGELOG.md`: one "Changed" entry: the tenant is optional for a user sign-in and for a
  customer context with a customer account.

## Calls made by the designer, not the user

- No new `cloud=` argument for a user flow. `Tenant(guid, cloud)` is already the way to skip
  every request.
- The personal-account case is detected by `ConsumerDomain`, not by the `9cd80435-...` GUID, so
  the tenant lookup is skipped.
- A personal customer account given without a tenant raises `ValueError`.

## Known limits

### A personal account on a domain Microsoft does not mark as a consumer domain

The user lookup sets `ConsumerDomain` for the domains Microsoft lists as consumer domains,
also when an Entra tenant has verified the domain. Measured 2026-12-18:

| Address | `NameSpaceType` | `DomainName` | `ConsumerDomain` |
|---|---|---|---|
| `nobody@yahoo.com` | Federated | live.com | true |
| `nobody@icloud.com` | Managed | icloud.com | true |
| `nobody@proton.me` | Managed | proton.me | true |
| `nobody@fastmail.com` | Managed | fastmail.com | not set |
| `nobody@<unregistered domain>` | Unknown | none | not set |
| `nobody@example.com` | HTTP 400, empty body | | |

A personal account at a domain that a company's tenant has verified, and that is not marked
as a consumer domain (`fastmail.com`), is sent to that company's tenant. The sign-in then fails
with Entra's error, because the account is not in that tenant. The package cannot tell this
account from a work account before sign-in. The consumer gives the tenant, for example
`Tenant("consumers", COMMERCIAL)`. A personal account at an unregistered domain gets
`TenantNotFound`. The user accepted these limits.

### What a personal account can do at the personal-account tenant

The package does not check what a personal account can do at the personal-account tenant. The
default client ids are apps for work accounts, and ARM and Exchange are likely to refuse its
tokens. The first request then fails with Entra's error. Testing what a personal account can
do there is deferred: this feature builds the sign-in, and the user tests the rest later.

## Left to the builder

- The name of the new classmethod, and whether its result type is `Tenant`.
- How a repeated `get_tenant_context(username=...)` call finds the context it made before
  without running the lookups again (today `_look_up` keeps tenant lookups by name).
- Fakes for the user lookup in the unit tests, and a live test that signs in with `username`
  only, with a work account.
