# azure-auth

AGENTS: Any time there is confusion over what a term means, add it here.

## Language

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
