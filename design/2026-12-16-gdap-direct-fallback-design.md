# GDAP sign-in with a fallback to a customer account

Date: 2026-12-16

## Intent

A customer context from `get_tenant_context()` gets tokens through the partner's GDAP
sign-in. It never opens a sign-in window. When Entra refuses it, the caller has to build a
second context for an account in the customer tenant and retry. `docs/gdap.md` shows this as
a 60-line recipe that each caller copies.

This feature adds that fallback to azure-auth. A caller gives a customer tenant and an account
in that tenant (the customer account). The context tries the partner sign-in first, with the
partner's account in the partner tenant (the partner account). If Entra refuses it, the context
signs in with the customer account.

A working sync implementation of the same sign-in steps exists in m365-gdap-runner:
`PartnerSession.check_access()` and its helpers in `src/m365_gdap_runner/session.py`.

## Goals

- A customer context that tries the partner sign-in first and falls back to a sign-in with the
  customer account (the customer sign-in).
- By default, the context chooses the account separately for each client, at that client's first
  token request. Sign-in happens at the same moment today. Neither the client nor the caller
  chooses.
- A caller that needs one account for every client in a tenant can sign in all its clients at
  once, before any work. The context then uses one account for every client.
- Neither sign-in expects the caller to have signed in beforehand. Each one opens a window
  when it has no usable sign-in.
- Works with the async clients and the generated sync clients.

## Non-goals

- A loop over tenants, parallel checks, progress output, or prompts on the terminal. These
  belong to the caller. `before_browser_opens=` is the hook a caller uses to act before a
  customer sign-in window opens, for example to open a page that holds the password.
- A flag to skip the partner sign-in for a tenant. A caller that wants that builds a plain
  `AuthContext` for the customer.
- App flows and managed identities. GDAP roles do not apply to application tokens.

## Anti-goals

- A context that changes accounts after a client has used a token from one of them. Once a
  client has a token from one account, it keeps that account for its life.
- A window from a customer context created without `username=`. Those contexts keep today's
  behavior.
- Falling back on an error that says nothing about whether GDAP reaches the tenant. These are
  raised, and no fallback happens:
  - a network error;
  - an Entra server error (a 5xx). Both sign-ins send their token request to the same
    endpoint, the customer tenant's, so the customer sign-in would most likely fail the same way.
    The choice of account is also kept for the rest of the run, so one temporary fault would
    move the client to the customer account for good;
  - a local error, such as a locked keyring (`KeyringLocked`), a cache that cannot be encrypted
    (`CacheEncryptionUnavailable`), an unusable broker (`BrokerUnavailable`) or two cached
    accounts for one username (`AccountSelectionRequired`). The customer sign-in uses the same
    cache and settings, so it would fail the same way.

## Approaches considered

1. **Check every client before any work, as the only behavior.** The caller lists its clients
   when it creates the context, and the context signs each one in before it is returned.
   Rejected: it adds a required sign-in step before any client exists, and the caller has to
   repeat the client ids and scopes that the clients already hold. Today a context makes no
   network call except the tenant lookup.
2. **Choose at each token request, with a separate choice for each client.** This fits the
   current model, where sign-in happens at the first request or at `client.login()`. The cost:
   Graph can use the partner account while Exchange uses the customer account, in the same
   tenant. The two accounts have different roles, and both appear in the customer's audit log.
3. **Approach 2, plus an opt-in call that signs in all clients at once.** Callers that need one
   account call it before any work. **Chosen.**

A flag `single_account=True` was also considered. With that flag, the first client's choice
would fix the account for the whole context, and a later client that failed would raise. It
was rejected because it never moves everything to the customer account. If Graph worked
through the partner and Exchange then failed, the caller would have to build a new context
and start that tenant again.

## Design

### Creating the context

`get_tenant_context()` gets an optional `username=`, the customer account:

```python
customer_auth = partner.get_tenant_context(tenant_id, username="admin@fabrikam.com")
```

- Without `username=`, it behaves as it does today.
- With `username=`, the customer sign-in copies the partner context's settings: cache and cache
  path, client id, browser, browser timeout and lookup clouds.
- `before_browser_opens=` is also accepted with `username=`. It applies to the customer
  sign-in's windows only.
- `username=` on a partner context that is an app flow or a managed identity raises
  `ValueError`.
- `retry_partner=` is also accepted with `username=`. It defaults to `True`. See "Default
  behavior" for what `False` changes.
- Calling it again with the same tenant and username returns the same object. With a
  different username, it returns a different object. With the same tenant and username but a
  different `cloud`, `before_browser_opens` or `retry_partner`, it raises `ValueError`.

### Default behavior: a separate choice for each client

The context makes a separate choice for each client, not for each client id. For two clients
with the same client id, such as two Graph clients, it chooses twice. A caller that wants to
keep the account chosen for the first client reuses that client.

At a client's first token request:

1. The context tries the partner sign-in, without a window. If the partner has no sign-in for
   that client id (nothing in the cache for it), the partner signs in at the partner tenant,
   which opens a window, and the context tries again.
2. If Entra refuses it with AADSTS 50078 or 70043, the customer's Conditional Access policy
   finds the partner sign-in too old. Renewing a sign-in keeps the time of the first one, so
   the partner signs in again with `reauthenticate=True` for that client id, which asks for
   the password again. The context then tries the partner sign-in again.

   The context does the same when the partner's saved sign-in no longer works, for example
   because it expired (AADSTS 700082) or the password changed (AADSTS 50173). To find that out,
   when Entra refuses the partner sign-in with any other `InteractionRequired`, the context
   silently asks Entra for a new token in the partner tenant for the same client id. If Entra
   refuses that too, the saved sign-in no longer works, and the partner signs in again. If
   Entra issues the token, the refusal comes from the customer tenant, and the context goes to
   step 3.

   If the partner's window in step 1 or 2 is closed, cancelled or times out, or the sign-in
   at the partner tenant fails, the context goes to step 3 for that client. The next client
   tries steps 1 and 2 again, with a new window if one is needed, also when it has the same
   client id. The cause of a failed sign-in is not known, so the next try may succeed.
3. If Entra still refuses the partner sign-in, the context signs in as `username`. Entra
   refuses it when the error is `InteractionRequired`, `ConsentRequired`, or another
   `AuthError` made from Entra's answer (its `error` field holds the OAuth error, such as
   `invalid_grant` for AADSTS50020). Every other error is raised (see Anti-goals). If the
   partner failure was `ConsentRequired`, the customer sign-in opens Entra's consent screen, so
   an administrator can tick "Consent on behalf of your organization". GDAP then reaches that
   customer on later runs.
4. The client keeps the account that worked, for its life.

With `retry_partner=False`, after the first client in a customer context uses the customer
sign-in, for any reason, every later client in that context goes straight to step 3. No
partner window opens for them.

Further rules:

- **Graph's scope check.** `GraphClient._token()` (`src/azure_auth/clients/graph.py`) checks
  the granted scopes before it asks the context for a token. In a context that may not prompt,
  it raises `ConsentRequired` itself. That `ConsentRequired` counts as a partner failure, so
  the fallback must also catch it. The fallback therefore cannot live only in
  `AuthContext._acquire()`.
- **Graph's `grant_when_possible=True`.** When the scope check finds a missing scope, the client
  first tries to add it to the application's grant, through the partner account. If the partner
  has no usable sign-in yet, steps 1 and 2 sign the partner in first. The requests
  that read and change the grant do not fix the account for the client. If the application
  lacks `DelegatedPermissionGrant.ReadWrite.All` in the customer tenant, or the grant cannot be
  read or changed, the context signs in as `username`. If the grant was changed but no token
  carries the new scope yet, the client raises `ConsentRequired`, as today, and no fallback
  happens: a later request through the partner account succeeds.
- **The Exchange routing header.** Exchange and Security & Compliance requests carry an
  `X-AnchorMailbox` header. For a client that uses the partner account it names the customer
  tenant's system mailbox, as today. For a client that uses the customer account
  it names that account (`UPN:<username>`), as in a plain `AuthContext` for that tenant.
- **Requests on the context itself.** `acquire_token()` and `login()` called on the customer
  context, not through a client, keep one choice for each client id. Otherwise each such call
  would try the partner sign-in again.
- **Silent checks choose nothing and sign nobody in.** `granted_scopes()` and other silent
  requests do not fix the account for a client. Only a token for the client's own scopes fixes
  it. Steps 1 and 2 do not apply to them, also when the client already uses the partner
  account. They raise `InteractionRequired` instead of opening a window, as they do today.
  Before an account is chosen for the client, a silent request uses the partner account. If
  Entra refuses it, the request raises that error and does not try the customer account. A
  fallback would usually need a sign-in window, which a silent request never opens.
- **A newer partner sign-in.** Before step 2 asks for the partner password, the context checks
  whether the partner has signed in at the partner tenant, for that client id, since the
  sign-in that the refused token came from. Another customer context may have caused that
  newer sign-in. If there is one, the context tries the partner sign-in again with it, without
  a window. It asks for the password only when the refused token came from the newest partner
  sign-in. There is no limit on how often the partner signs in again: customer tenants can
  set different limits on the age of a sign-in, and a new partner sign-in is preferred over the
  customer sign-in.
- **Step 2 on later requests.** Step 2 also applies to a client that already uses the
  partner account, for example when a refresh fails with AADSTS 50078 after an hour, or when
  the partner's password changes during the run. It does
  not switch accounts. If the partner is still refused after it signs in again, the error is
  raised.
- **`client.login()` options on a context created with `username=`.** `consent=True`,
  `reauthenticate=True` and `pick_account=True` go to the customer account, and fix that
  client to it. The partner account cannot open a window in a customer tenant. If that client
  already uses the partner account, they raise `ValueError`, because the account would
  change.

### Which account a client uses

A fallback succeeds without an error, so the caller needs a way to read which account each
client's tokens are issued to. Otherwise a GDAP failure that an admin must fix (no
relationship, a missing role, missing consent) stays hidden.

- `AuthContext.username_for(client) -> str | None` returns the username of the account that
  the client's tokens are issued to. It returns `None` before the client's first token.
- On a context without a fallback it returns the context's `username`, so callers can use it
  on any context.
- `AuthContext.partner_error_for(client) -> AuthError | None` returns the error that sent the
  client to the customer sign-in, as an exception object. A caller can format it itself or
  tell the admin what to fix. It returns `None` for a client that uses the partner account,
  before the client's first token, and on a context without a fallback.
  - After `login_all()` moved every client to the customer account, it returns, for every
    client, the error of the client that the partner sign-in failed for.
  - When the context never tries the partner sign-in because the customer is in another cloud,
    it returns an `AuthError` that says so.
- Right before the customer sign-in opens a window, azure-auth logs the partner error at INFO,
  with the customer account's username. The line is logged on the thread that opens the
  window, so whatever the caller attaches to log records on that thread applies to it.
- The async view has the same methods.

### One account for every client

```python
customer_auth.login_all(graph, exchange)            # sync clients
await customer_auth.aio.login_all(graph, exchange)  # async clients
```

- Every client gets a new token from Entra through the partner sign-in, as
  `client.login(fresh=True)` does. Steps 1 and 2 above apply to each one.
- A Graph client with `grant_when_possible=True` first tries to add its missing scopes through
  the partner account, as at a first request.
- If every client succeeds, the context uses the partner account for every client.
- If Entra refuses any client, every client signs in as `username`. Any other error is
  raised. A client whose partner failure was `ConsentRequired` gets the consent screen.
- After the call, the context uses that one account for every client, including clients not
  passed to the call and requests on the context itself. A later refusal raises the error and
  does not switch accounts.
- It must be called before any client of that context sends a request. If the context has
  already chosen an account for any client or request, it raises `ValueError`, because the
  call could otherwise switch an account that a client has already used.
- Every client passed in must use that context. Otherwise it raises `ValueError`.
- The sync call takes sync clients and the async call takes async clients. Otherwise it raises
  `TypeError`.
- If a sign-in fails partway, for example the customer sign-in for Exchange after Graph's
  succeeded, the call raises that error and leaves no account chosen for any client. The
  caller can call it again. Tokens already received stay in the cache.

#### Trying the partner sign-in without a window

```python
customer_auth.login_all(graph, exchange, silent=True)
```

A caller may need to know whether the partner sign-in works without showing anything, for
example a job with nobody at the screen, or a caller that decides when and on which thread
sign-in windows open.

- With `silent=True`, the call tries the partner sign-in for every client and never opens a
  window.
- Steps 1 and 2 never sign the partner in. A failure that needs a partner sign-in is raised.
  The silent request to the partner tenant in step 2 is still made, and the message of the
  raised error says whether the partner's saved sign-in still works.
- A Graph client with `grant_when_possible=True` still tries to add its missing scopes through
  the partner account. Those requests open no window.
- If every client succeeds, the context uses the partner account for every client, as without
  `silent=True`.
- If any client fails, the call raises the partner error and chooses no account for any client.
  It never falls back to the customer account.
- The caller then calls `login_all()` without `silent=True` on the thread where it wants
  windows. That call tries the partner sign-in again, which costs one token request for each
  client, and falls back as described above.
- The other rules of `login_all()` apply: it raises `ValueError` once an account is chosen, and
  it checks the clients passed in.
- `silent=True` is also accepted on a context created without `username=`. There it gets a new
  token from Entra for every client without a window, and raises any failure.

### When both sign-ins fail

The context raises the customer sign-in's error. Its `partner_error` attribute holds the
partner sign-in's error, as an exception object, so a caller can format each error itself.
The message gives both reasons: `partner: <why>; customer: <why>`. Without `username=`,
errors are the same as today, and `partner_error` is `None`.

### The customer's cloud

The partner sign-in works only in the partner's cloud. A client takes its hosts, resource and
default client id from `auth.tenant.cloud` when it is built (`src/azure_auth/clients/base.py`).
So the context must know its cloud before any client is built, and it cannot change it later.

- By default the customer context uses the partner's cloud, as today. No lookup is made.
- With `username=`, the caller can also pass the customer's cloud. If it differs from the
  partner's, the context never tries the partner sign-in, and every client uses the customer
  sign-in in that cloud.
- If the cloud is not passed and the customer is in another cloud, both sign-ins fail and the
  error is raised. Looking the tenant up when the context is created would cost a request to
  every cloud's sign-in host for every customer, and a GUID costs none today.

## Constraints

- `AuthContext` is sync code. `AsyncAuthContext` wraps it.
- The clients are written as async code in `src/azure_auth/clients/`.
  `scripts/generate_sync.py` writes the sync clients in `src/azure_auth/_sync/` from them. To
  change a sync client, change the async client and run
  `uv run python scripts/generate_sync.py`. Edits made directly in `_sync/` are overwritten the
  next time the generator runs, and `tests/integration/test_sync_mirror.py` fails while they
  are there.
- Two threads or tasks may request tokens for the same customer context at once. The choice
  for each client must happen once. Requests that need the same partner sign-in in step 1
  or 2 at the same time share one window and get its result, success or failure. A later
  request may open a new window.
- Read `AGENTS.TESTING.md` before writing code. Tests come first.
- Logs must never carry tokens (`tests/integration/test_no_secrets_in_logs.py`).
- Pep8, type hints on every signature, docstrings on every function and class, and a line
  length of 100.

## Docs and changelog

- `docs/gdap.md`: replace the section "Fall back to an interactive sign-in" with this feature.
  Show the default first, then the call that signs in all clients. Keep the note that a
  partner user cannot sign in to a customer tenant through the browser (AADSTS90099).
- `CHANGELOG.md`: one "Added" entry.

## Left to the builder

- The parameter that names the customer's cloud.
- How a client tells the context which client a token request comes from. Today a client
  sends only its scopes and client id (`AuthContext._acquire()`).
- The scopes the partner signs in with in steps 1 and 2. They must be scopes the partner
  tenant has consented to, or the partner sign-in shows a consent screen. For Graph,
  `DelegatedAdminRelationship.Read.All` is one choice; for the other clients, the resource's
  default scope.
- Whether `partner_error` is on `AuthError` itself or on a subclass, and whether the partner
  error is also the raised error's `__cause__`.
- What else is logged, and at which level.
- Live tests: which customer tenants show each failure (no GDAP relationship, missing consent,
  a sign-in that is too old). `tests/live/test_gdap.py` holds the current GDAP live tests.
