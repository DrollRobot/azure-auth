# Clouds and tenants

You don't need to say which Microsoft cloud a tenant is in. When you create a context with a
tenant GUID or domain name, it looks up the tenant's cloud, and every client using the context
calls that cloud's service URLs. The lookup sends one request each to the commercial and US
government sign-in hosts, in parallel, and needs no sign-in. China tenants are found too (see
[Choose the sign-in hosts the lookup asks](#choose-the-sign-in-hosts-the-lookup-asks)).

The result is in `auth.tenant`:

```python
auth = AuthContext("contoso.us", username="admin@contoso.us")  # the lookup finds GCC High

auth.tenant.id  # the tenant GUID
auth.tenant.cloud  # the cloud: US_GOV here
auth.tenant.domain  # "contoso.us"; None when the context was given a GUID
auth.tenant.oidc  # the tenant's OpenID Connect configuration, from the lookup
auth.tenant.region_sub_scope  # "GCC", "DODCON" (GCC High), "DOD", or None
```

Error messages name the tenant by its domain when it is known, otherwise by its GUID.

## Find the tenant from the username

A user sign-in needs only the username. Without a tenant, the context finds the tenant from
the username, with two requests that need no sign-in:

1. The user lookup asks the same sign-in hosts as the tenant lookup for the username's realm.
   The host of the account's own cloud answers with a domain that the tenant has verified, so
   a user principal name in any of the tenant's domains works, and so does an address in an
   unverified subdomain of one (`nobody@foo.contoso.com` gives `contoso.com`).
2. The tenant lookup of that domain gives the tenant's GUID and cloud, as above.

```python
auth = AuthContext(username="admin@contoso.us")  # finds the GCC High tenant
```

Giving the tenant saves requests:

| Given | Requests before sign-in |
|---|---|
| `username` only | the user lookup, then the tenant lookup |
| `username` and a tenant GUID or domain name | the tenant lookup |
| `username` and a `Tenant` you build | none |

`Tenant.lookup_user()` runs both lookups without creating a context.

### Personal Microsoft accounts

For an address that Microsoft lists as a personal (consumer) domain, such as `gmail.com` or
`outlook.com`, the user lookup says so. The context then signs in at Microsoft's
personal-account tenant (`9188040d-6c67-4c5b-b112-36a304b66dad`), with no tenant lookup.

The username cannot name any other tenant for a personal account. A personal account that
works in a company's or a training tenant, where it was added as a guest, needs that tenant:
`AuthContext("<tenant GUID>", username="someone@outlook.com")`.

A personal account at a domain that a company's tenant has verified, and that Microsoft does
not list as a consumer domain (`fastmail.com`), is sent to the company's tenant, and the
sign-in fails there. Give its tenant: `Tenant("consumers", COMMERCIAL)` for the
personal-account tenant itself.

## The clouds

| Cloud | Constant | Name | Sign-in | Graph |
|---|---|---|---|---|
| Commercial, including GCC | `COMMERCIAL` | `Commercial` | `login.microsoftonline.com` | `graph.microsoft.com` |
| US Government GCC High | `US_GOV` | `USGov` | `login.microsoftonline.us` | `graph.microsoft.us` |
| US Government DoD | `US_GOV_DOD` | `USGovDoD` | `login.microsoftonline.us` | `dod-graph.microsoft.us` |
| China (21Vianet) | `CHINA` | `China` | `login.chinacloudapi.cn` | `microsoftgraph.chinacloudapi.cn` |

Each constant has every service URL for its cloud, including Resource Manager, Exchange and
Security & Compliance:

```python
from azure_auth.clouds import COMMERCIAL, US_GOV

US_GOV.graph  # "https://graph.microsoft.us"
COMMERCIAL.arm  # "https://management.azure.com"
```

## Look a tenant up without signing in

`Tenant.lookup()` runs the same lookup without creating a context. It works for any tenant's
domain name or GUID, not only yours, and uses only public endpoints.

```python
from azure_auth import Tenant

tenant = Tenant.lookup("contoso.com")
tenant.id  # the GUID, also when looked up by domain
tenant.cloud.name  # "Commercial", "USGov", "USGovDoD" or "China"
tenant.cloud.graph  # that cloud's Graph
```

## Give a context a `Tenant`

A context also accepts a `Tenant` instead of a string, and then does no lookup. Use this to
check the tenant before signing in, or to skip the lookup:

```python
from azure_auth import AuthContext, Tenant
from azure_auth.clouds import CHINA, COMMERCIAL, US_GOV

# Check the tenant before signing in.
tenant = Tenant.lookup("contoso.com")
if tenant.cloud is CHINA:
    raise SystemExit("no service in this cloud")
auth = AuthContext(tenant, username="admin@contoso.com")

# GUID and cloud already known: no lookup request.
auth = AuthContext(Tenant("<tenant GUID>", US_GOV), username="admin@contoso.us")

# A multi-tenant authority, which has no single tenant to look up.
auth = AuthContext(Tenant("organizations", COMMERCIAL), username="someone@contoso.com")
```

A `Tenant` you build yourself is not checked. If its cloud is wrong, an app sign-in fails right
away (AADSTS700023). A user sign-in succeeds, but the first request fails: the wrong cloud's
Graph answers `401 InvalidAuthenticationToken: InvalidCloudInstance`.

## Choose the sign-in hosts the lookup asks

The lookup asks the commercial and US government sign-in hosts at the same time, and waits for
the slowest answer. It asks the China host only when you name China. Many networks cannot reach
the China host, and every lookup would then wait for the full timeout.

The commercial host also finds China tenants, by GUID or domain name.

```python
# Ask the China host too.
tenant = Tenant.lookup("contoso.cn", clouds=[COMMERCIAL, US_GOV, CHINA])

# Ask only the commercial host.
auth = AuthContext("contoso.com", username="admin@contoso.com", lookup_clouds=["Commercial"])
```

Passing the cloud as the second argument, as in `Tenant.lookup("contoso.cn", CHINA)`, also
asks that cloud's host. A context's `lookup_clouds` also applies to its `get_tenant_context()`
lookups.

## Change how long the lookup waits

Each lookup request waits up to 10 seconds for a sign-in host to connect and answer. The
sign-in hosts usually answer in under a second, so the limit matters only when a network
silently drops the traffic to a host. Give another limit, in seconds:

```python
tenant = Tenant.lookup("contoso.com", timeout=5)

# Every lookup the context runs, including those of get_tenant_context().
auth = AuthContext(username="admin@contoso.com", lookup_timeout=5)
```

## When the lookup fails

If the lookup can't find the tenant's cloud, creating the context raises one of these:

```python
from azure_auth import AmbiguousTenant, AuthContext, NetworkError, TenantNotFound

try:
    auth = AuthContext(name, username=username)
except TenantNotFound:
    print(f"No tenant is called {name} in any cloud")
except AmbiguousTenant as error:
    print(f"{name} is a different tenant in each of: {error.candidates}")
except NetworkError:
    print("A sign-in host did not answer; the tenant may be behind it")
```

| Error | Cause |
|---|---|
| `TenantNotFound` | No tenant has that id or domain name in any cloud. Given only a username: no sign-in host knows the username's domain. Give the tenant. |
| `AmbiguousTenant` | The name is a different tenant in two of the clouds asked. This is rare. The known cases are `21vianet.com` (commercial and China) and a Microsoft services tenant GUID (commercial and US government). Look the name up in the cloud you mean, with `Tenant.lookup(name, cloud)`. |
| `NetworkError` | A host couldn't be reached, and the others didn't find the tenant. An unreachable host is skipped with a warning (logger `azure_auth.auth.tenant`), and the hosts that answered decide the result. |
| `ValueError` | `common`, `organizations` and `consumers` name no single tenant. Build the `Tenant` yourself (above). |

## Graph in China

Microsoft Graph Command Line Tools, the default Graph client id, does not exist in the China
cloud. There, `GraphClient` needs an application of your own:

```python
graph = GraphClient(auth, client_id=MY_APP_ID, scopes=["User.Read.All"])
```

The Azure PowerShell and Exchange Online PowerShell client ids exist in every cloud.
