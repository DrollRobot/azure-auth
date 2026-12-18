# GDAP: many customer tenants

A user of the partner's tenant (the home tenant) signs in once. The code can then make requests
in every customer tenant that the partner's GDAP relationships cover, without signing in to
each one. For a customer that GDAP can't reach, the context can fall back to an account that
belongs to that customer.

## Entra setup

- **Relationships:** a GDAP relationship with each customer, with the Entra roles the work
  needs, assigned to a security group the partner user is in. This package does not create or
  manage relationships.
- **Home tenant:** `DelegatedAdminRelationship.Read.All` for `list_customers()`. The first
  sign-in asks for it.
- **Each customer tenant:** consent for the application and the scopes you use. For Graph with
  the default client id, the application is Microsoft Graph Command Line Tools. Only an
  account in the customer tenant can consent; Entra refuses a partner user (AADSTS90099). So
  each customer may have granted different scopes, or none.

```python
async with GraphClient(partner, scopes=["DelegatedAdminRelationship.Read.All"]) as home:
    await home.login()  # the home sign-in; asks for consent the first time
```

## Example

```python
import asyncio

from azure_auth import AuthContext, ConsentRequired, GraphClient, InteractionRequired


async def main() -> None:
    partner = AuthContext("partner.com", username="admin@partner.com", cache="disk")

    async with GraphClient(partner, scopes=["DelegatedAdminRelationship.Read.All"]) as home:
        customers = await home.list_customers()

    for customer in customers:
        customer_auth = partner.get_tenant_context(customer["tenantId"])
        async with GraphClient(customer_auth, scopes=["User.Read.All"]) as graph:
            try:
                users = await graph.get_all("/users", params={"$select": "id"})
            except (ConsentRequired, InteractionRequired) as error:
                print(f"skipped {customer['displayName']}: {error}")
                continue
        print(customer["displayName"], len(users))


asyncio.run(main())
```

- `get_tenant_context()` returns a context for the customer tenant that uses the home sign-in:
  the same credentials, cache, username and cloud. A tenant GUID needs no network request; a
  domain name is looked up once, then remembered. Calling it again for the same tenant returns
  the same context object.
- **A customer context never opens a sign-in window**, so a loop over fifty customers can't
  open fifty windows. If it can't get a token without one, it raises `InteractionRequired` or
  `ConsentRequired`, with the customer's `tenant_id`. A context created with `username=` is
  the exception: see [Fall back to a customer account](#fall-back-to-a-customer-account).
- `list_customers()` returns each customer once, even when several relationships cover it, as
  the object Graph returns (`tenantId`, `displayName`, and the rest).
- `customer_auth.home` is the context you created (`partner`). To check whether a context came
  from `get_tenant_context()`, test `auth.home is not auth`.

## Other clients in customer tenants

Every client works with a customer context. Each client id needs one sign-in, in the home
tenant.

```python
async with ExchangeClient(customer_auth) as exchange:
    config = await exchange.run("Get-OrganizationConfig")

async with ArmClient(customer_auth) as arm:
    subscriptions = await arm.get_all("/subscriptions", api_version="2022-12-01")
```

The Exchange client sends a customer's requests through that tenant's system mailbox, with no
setup.

## Check what each customer allows

A Graph client given `scopes=` first checks which scopes the customer has granted. If any are
missing, it raises `ConsentRequired` right away, listing the granted and missing scopes:

```python
try:
    users = await graph.get_all("/users")
except ConsentRequired as error:
    print("granted:", error.granted, "missing:", error.missing)
```

`granted_scopes()` asks Entra each time, with no caching, and never opens a sign-in window. Use
it to list what each customer allows before starting work:

```python
for customer in customers:
    async with GraphClient(partner.get_tenant_context(customer["tenantId"])) as graph:
        print(customer["displayName"], sorted(await graph.granted_scopes()))
```

## A customer wants a newer sign-in

`InteractionRequired` with AADSTS code 50078 or 70043 means the customer's Conditional Access
policy rejects the home sign-in as too old. A context created with `username=` signs the
partner in again by itself. In any other customer context, sign in again in the home tenant
with `login(reauthenticate=True)`, through a client with the same client id, then retry:

```python
STALE_SIGN_IN = {50078, 70043}

try:
    users = await graph.get_all("/users")
except InteractionRequired as error:
    if not error.error_codes & STALE_SIGN_IN:
        raise
    async with GraphClient(partner, scopes=["DelegatedAdminRelationship.Read.All"]) as home:
        await home.login(reauthenticate=True)
    users = await graph.get_all("/users")
```

## Fall back to a customer account

Entra refuses the partner a token for a customer that has no relationship with the partner,
or none that covers the partner user, and for a customer that hasn't consented to the
application. For such a customer, give `get_tenant_context()` an account in that customer's
tenant (the customer account). The context tries the partner's sign-in first, and signs in
with the customer account where Entra refuses it. A missing GDAP role is not such a refusal:
Entra issues the token, and the service answers 403 (`ResourceError`), which does not fall
back.

```python
import asyncio

from azure_auth import AuthContext, GraphClient


async def main() -> None:
    partner = AuthContext("partner.com", username="admin@partner.com", cache="disk")
    customer_auth = partner.get_tenant_context(
        "<customer tenant id>", username="admin@fabrikam.com"
    )

    async with GraphClient(customer_auth, scopes=["User.Read.All"]) as graph:
        users = await graph.get_all("/users", params={"$select": "id"})
        print(len(users), "users, signed in as", customer_auth.username_for(graph))
        partner_error = customer_auth.partner_error_for(graph)
        if partner_error is not None:
            print("GDAP did not reach this customer:", partner_error)


asyncio.run(main())
```

The customer tenant can be left out: `partner.get_tenant_context(username="admin@fabrikam.com")`
finds it from the customer account's username, as `AuthContext(username=...)` does (see
[Find the tenant from the username](clouds.md#find-the-tenant-from-the-username)). A personal
Microsoft account as the customer account needs the customer tenant, because GDAP cannot reach
the personal-account tenant: without it, `get_tenant_context()` raises `ValueError`.

Each client chooses its account at its first token request, the moment it would sign in
anyway:

1. The context asks for a token through the partner's sign-in, without a window. If the
   partner has no sign-in for that client id, the partner signs in at home, which opens a
   window, and the context asks again.
2. If the customer finds the partner's sign-in too old (AADSTS 50078 or 70043), or the
   partner's saved sign-in no longer works, for example because it expired or the password
   changed, the partner signs in again at home and enters the password. The context then asks
   again. If the partner has signed in again since, through any context, that newer sign-in
   is used without a window.
3. If Entra still refuses the partner, the customer account signs in. It opens a window in
   the customer tenant when the cache holds no usable sign-in for it. When the partner was
   refused for missing consent, that window is Entra's consent screen: an administrator of
   the customer can tick **Consent on behalf of your organization**, and GDAP then reaches
   that customer on later runs.
4. The client keeps the account that gave its token for its life.

Every client chooses for itself, so a Graph client can use the partner account while an
Exchange client in the same tenant uses the customer account. Requests that need the same
partner sign-in at the same moment share one window. If the partner's window is closed or
times out, or Entra refuses the partner sign-in, that client falls back to the customer
account; the next client tries the partner again, with a new window if needed.

- **Only Entra's refusal falls back.** A network error, a server error (5xx) from Entra, and a
  local error such as `KeyringLocked`, `CacheEncryptionUnavailable`, `BrokerUnavailable` or
  `AccountSelectionRequired` are raised, and no account is chosen for the client.
- **Which account a client uses:** `customer_auth.username_for(client)` returns the username
  its tokens are issued to, or `None` before its first token. On any other context it returns
  the context's `username`. `customer_auth.partner_error_for(client)` returns the error that
  sent the client to the customer account, or `None` for a client on the partner account. A
  fallback raises nothing, so check these to find a GDAP problem an administrator must fix.
- **The log:** right before the customer account's window opens, the partner's error is
  logged at INFO by the `azure_auth.auth.fallback` logger, with the customer account's
  username, on the thread that opens the window. Nothing is logged when the cache answers.
- `before_browser_opens=` is called right before each of the customer account's windows. The
  partner's own windows call the partner context's.
- `retry_partner=False`: once one client has signed in with the customer account, every later
  client of the context goes straight to it, and no more partner windows open.
  `partner_error_for()` then gives those clients the first client's partner error. When the
  first client reached the customer account through a `login()` option, it gives an error
  saying so. These clients never tried the partner sign-in, so they show no consent screen,
  and their log line and errors say the partner sign-in was not tried.
- **Exchange and Security & Compliance** route a client on the partner account through the
  customer's system mailbox, and a client on the customer account through that account's own
  mailbox (`UPN:<username>`), as a context of the customer's own would.
- **Graph's scope check and `grant_when_possible`** go through the account the client is
  trying, so the partner account grants a missing scope first. When the grant can't be made,
  the customer account signs in. When the grant was made but no token carries the new scopes
  yet, the client raises `ConsentRequired` and doesn't fall back: a request through the
  partner a minute or so later succeeds.
- **Silent requests choose nothing.** `granted_scopes()` asks through the account the client
  uses. Before the client's first token it asks the partner account, or the customer account
  for a customer in another cloud. It never signs anyone in, and raises Entra's refusal
  without trying another account.
- `login(consent=True)`, `login(reauthenticate=True)` and `login(pick_account=True)` sign the
  customer account in and keep the client on it: the partner can't open a window in a
  customer tenant. On a client that already uses the partner account, they raise
  `ValueError`.
- Requests on the context itself, such as `customer_auth.acquire_token()`, keep one account
  for each client id.
- The customer account's sign-in uses the partner context's cache, client id, browser and
  broker settings. Calling `get_tenant_context()` again with the same tenant and username
  returns the same context; with another `cloud`, `before_browser_opens` or `retry_partner`,
  it raises `ValueError`. An application or a managed identity can't be given `username=`.
- The customer account must belong to the customer's tenant. A partner user can't sign in
  there through the browser: they have no user object in the customer tenant, and Entra
  refuses them (AADSTS90099).

### One account for every client

Each client choosing for itself means a Graph client and an Exchange client can use different
accounts in one tenant, with different roles, and both appear in the customer's audit log. To
use one account for every client, sign them all in with `login_all()` before any request:

```python
async with (
    GraphClient(customer_auth, scopes=["User.Read.All"]) as graph,
    ExchangeClient(customer_auth) as exchange,
):
    await customer_auth.aio.login_all(graph, exchange)
    users = await graph.get_all("/users", params={"$select": "id"})
    config = await exchange.run("Get-OrganizationConfig")
```

With the blocking clients of `azure_auth.sync`, call `customer_auth.login_all(graph, exchange)`.

- Each client gets a new token from Entra through the partner's sign-in, as
  `client.login(fresh=True)` does, and steps 1 and 2 above apply. A Graph client with
  `grant_when_possible=True` first tries to grant its missing scopes through the partner.
- If every client succeeds, every client uses the partner account. If Entra refuses any of
  them, every client signs in with the customer account; a client refused for missing consent
  gets the consent screen.
- Afterwards the context uses that one account for every client, including clients not passed
  in and requests on the context itself. A later refusal is raised and switches nothing.
  `partner_error_for()` returns the refused client's error for every client.
- It must come before any request of the context's clients: once an account is chosen for any
  client or request, it raises `ValueError`. It also raises `ValueError` with no clients or
  with a client of another context, and `TypeError` for a blocking client passed to the async
  call, or the other way round.
- If a sign-in fails partway, the call raises that error and chooses no account for any client,
  so it can be called again. The tokens already received stay in the cache.

On any other context, `login_all()` signs each client in as `client.login(fresh=True)` does.

#### Try the partner sign-in without a window

`login_all(graph, exchange, silent=True)` tries the partner's sign-in for every client and
never opens a window: the partner is never signed in, and the call never falls back. Use it
where nobody is at the screen, or to decide yourself when and on which thread windows open.

- If every client succeeds, every client uses the partner account, as without `silent`.
- If any fails, the call raises the partner's error and chooses no account. The message of an
  `InteractionRequired` says whether the partner has a saved sign-in, and whether it still
  works; other refusals are raised as they are. Call `login_all()` again without `silent`
  where windows may open; it tries the partner again and falls back as above.
- `silent=True` also works on a customer context without `username=`. On a context that may
  open a window itself, such as `partner`, it raises `ValueError`.

### A customer in another cloud

The partner's sign-in works only in the partner's cloud. Clients take their hosts from the
context's cloud when they are built, so name the customer's cloud when it differs:

```python
customer_auth = partner.get_tenant_context(
    "<customer tenant id>", username="admin@fabrikam.us", cloud="USGov"
)
```

In another cloud than the partner's, the context never tries the partner's sign-in, and every
client signs in with the customer account there. Without `cloud=`, a tenant id is taken to be
in the partner's cloud, and a customer in another cloud fails both sign-ins.

### When both sign-ins fail

The context raises the customer account's error, of its own class, with both reasons in its
message: `partner: <why>; customer: <why>`, or `partner: not tried (<why>); customer: <why>`
for a customer in another cloud and for a client sent straight to the customer account by
`retry_partner=False`. Its `partner_error` attribute holds the partner's error, so
code can handle each one itself:

```python
from azure_auth import AuthError

try:
    users = await graph.get_all("/users")
except AuthError as error:
    if error.partner_error is not None:
        print("GDAP:", error.partner_error.error_codes, "customer account:", error.error_codes)
    raise
```

Without `username=`, `partner_error` is always `None`.

## Grant a missing scope yourself

If a customer has granted the application `DelegatedPermissionGrant.ReadWrite.All`, the
application can grant itself more scopes in that tenant. With `grant_when_possible=True`, the
client does that when the check above finds a missing scope:

```python
graph = GraphClient(
    partner.get_tenant_context(customer["tenantId"]),
    scopes=["Sites.Read.All"],
    grant_when_possible=True,
)
sites = await graph.get_all("/sites")
```

- The client adds the missing scopes, then asks for a new token every ten seconds until one
  includes them. This usually takes about a minute, and at most three, because Entra only adds
  a new grant to tokens it issues afterwards. `wait_for_grant=False` skips the wait: the first
  request fails with `ConsentRequired`, and a request about a minute later succeeds.
- Without `DelegatedPermissionGrant.ReadWrite.All`, or if the grant can't be read or changed,
  the client raises `ConsentRequired`, the same as without the flag.
- **The grant applies to the whole tenant.** Every user of that application in the customer
  tenant gets the scopes, still limited by their own roles. For a shared Microsoft application
  such as Graph Command Line Tools, that means everyone in that tenant who uses Graph
  PowerShell.
- Off by default. It only works in customer contexts, which can't show a consent screen. In a
  context with `username=`, the partner account makes the grant.

## An application across tenants

A multi-tenant application that each tenant has consented to can loop over tenants the same
way. Each tenant's context signs in separately, with the same credential.

```python
partner = AuthContext("partner.com", client_id=APP_ID, certificate_thumbprint=THUMBPRINT)

for tenant_id in tenant_ids:
    async with GraphClient(partner.get_tenant_context(tenant_id)) as graph:
        organization = await graph.get("/organization")
```

This is not GDAP: GDAP roles don't apply to application tokens. An application that uses a
managed identity as its credential can only reach its own tenant.

## Errors

| Error | Cause | What to do |
|---|---|---|
| `ConsentRequired` | The customer has not granted the application some of the scopes. `granted` and `missing` list them. | Ask the customer to consent, use `grant_when_possible`, or [fall back to a customer account](#fall-back-to-a-customer-account). |
| `InteractionRequired`, AADSTS 50078 or 70043 | The customer's policy rejects the home sign-in as too old. | `login(reauthenticate=True)` at home, then retry. A context with `username=` does this itself. |
| `InteractionRequired`, other | Nobody has signed in at home yet, or the home sign-in expired. | Sign in at home first. A context with `username=` does this itself. |
| Any `AuthError` with `partner_error` set | Both the partner's sign-in and the customer account's failed. | Read `partner_error` for why GDAP failed, and the error itself for the customer account. |
| `ResourceError` 403 (`GraphError`, ...) | The token is fine, but the GDAP roles do not allow the call. | Add the role to the relationship. |

`error_codes` holds Entra's AADSTS codes, so code can check the reason without parsing the
message. See [errors](errors.md).
