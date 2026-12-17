# azure-auth

Clients and helpers that sign in to Azure, Graph, Exchange and other Microsoft cloud systems,
for one's own tenant or for a customer's tenant.

## Language

### Signing in to a customer tenant

**Customer context**:
A context for one customer tenant, made from a partner's context and naming the customer's own
user to fall back to.
_Avoid_: tenant context, child context

**Partner sign-in**:
A sign-in to a customer tenant as the partner's user, through GDAP.
_Avoid_: GDAP sign-in, home sign-in

**Direct sign-in**:
A sign-in to a customer tenant as a user of that customer tenant.
_Avoid_: customer sign-in, fallback sign-in

**Client id**:
The id of the app registration that a client gets its tokens through. Graph, ARM and Exchange
each have a different one by default.
_Avoid_: app id
