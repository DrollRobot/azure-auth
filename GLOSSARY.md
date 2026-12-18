# azure-auth

AGENTS: Any time there is confusion over what a term means, add it here.

## Language

### Finding a tenant and signing in

**Tenant lookup**:
An unauthenticated request to a cloud's sign-in host for a tenant's OpenID Connect
configuration, by GUID or domain name. It gives the tenant's GUID and cloud. It opens no
window, so the package sends it to several clouds at the same time.
_Avoid_: sign-in request, discovery

**User lookup**:
An unauthenticated request to a cloud's sign-in host, `/common/userrealm/<username>`. It gives a
domain that the account's tenant has verified, and whether the address is a personal Microsoft
account. The package runs a tenant lookup of that domain to find the tenant.
_Avoid_: realm discovery, home realm discovery

**Interactive sign-in**:
A sign-in where the person enters their credentials, in a browser window or a broker prompt.
It goes to one cloud's sign-in host.
_Avoid_: sign-in request, login

### Signing in to a customer tenant

**Customer context**:
A context for one customer tenant, made from a partner's context. It uses the partner account,
and can also name a customer account to fall back to.
_Avoid_: tenant context, child context

**Partner account**:
The partner's user account, in the partner tenant. It reaches customer tenants through GDAP.
_Avoid_: partner user, home account

**Customer account**:
A user account in the customer tenant.
_Avoid_: direct account, direct user

**Partner sign-in**:
A sign-in to a customer tenant with the partner account, through GDAP.
_Avoid_: GDAP sign-in, home sign-in

**customer sign-in**:
A sign-in to a customer tenant with a customer account.
_Avoid_: fallback sign-in, direct sign in

**Client id**:
The id of the app registration that a client gets its tokens through. Graph, ARM and Exchange
each have a different one by default.
_Avoid_: app id
