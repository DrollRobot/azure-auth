"""The GDAP fallback: a partner sign-in that is renewed when a customer tenant needs it.

A *partner view* is a GDAP context for a customer tenant (:meth:`AuthContext._partner_view`).
When the customer tenant refuses its token, :func:`through_partner` works out why and, where a
new partner sign-in at the partner tenant would help, signs the partner in there and tries
once more. A *quiet* partner view never signs in; its error says whether the partner's saved
sign-in still works.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import requests
from msal.exceptions import MsalServiceError

from azure_auth.auth.errors import (
    LOCAL_ERRORS,
    AuthError,
    InteractionRequired,
    refused_by_entra,
)

if TYPE_CHECKING:
    from azure.core.credentials import AccessTokenInfo

    from azure_auth.auth.context import AuthContext

# AADSTS codes for a Conditional Access policy that finds the partner's sign-in too old: the
# multi-factor authentication (50078) or the sign-in itself (70043). Renewing a token keeps the
# time of the first sign-in, so only asking for the password again helps.
_TOO_OLD_CODES = frozenset({50078, 70043})


def _resource(scopes: list[str]) -> str:
    """Name the resource a token request is for, from its first scope.

    Args:
        scopes: The scopes requested.

    Returns:
        The first scope without its last path segment: ``https://graph.microsoft.com`` for
        ``https://graph.microsoft.com/User.Read``.
    """
    return scopes[0].rpartition("/")[0]


def _with_sentence(error: AuthError, sentence: str) -> AuthError:
    """Add a sentence to an error's message.

    Args:
        error: The error.
        sentence: The sentence, with its full stop.

    Returns:
        The same error, for raising.
    """
    error.args = (f"{str(error).rstrip('. ')}. {sentence}",)
    return error


def _raised_as_is(error: AuthError) -> bool:
    """Tell an error that no sign-in can fix from a failed or refused sign-in.

    Args:
        error: What a partner sign-in raised.

    Returns:
        ``True`` for a local error, and for Entra failing the request itself, such as a 5xx,
        which the context reports with the HTTP library's error as ``__cause__``.
    """
    return isinstance(error, LOCAL_ERRORS) or isinstance(
        error.__cause__, requests.HTTPError | MsalServiceError
    )


def _home_refusal(view: AuthContext, resource: str, client_id: str) -> AuthError | None:
    """Ask the partner tenant for a new token, to learn whether the saved sign-in still works.

    Args:
        view: The partner view.
        resource: The resource of the refused request.
        client_id: The client id of the refused request.

    Returns:
        Entra's refusal, or ``None`` when it issued the token.

    Raises:
        AuthError: If the request failed in a way that is not Entra's refusal, such as a local
            error or a 5xx.
        NetworkError: If Entra ID could not be reached.
    """
    try:
        view.home.acquire_token_silently(
            [f"{resource}/.default"], client_id=client_id, force_refresh=True
        )
    except AuthError as exc:
        if refused_by_entra(exc):
            return exc
        raise
    return None


def _quiet_refusal(
    view: AuthContext, refused: InteractionRequired, resource: str, client_id: str
) -> AuthError:
    """Say, in a quiet view's refusal, what a partner sign-in would have had to fix.

    Args:
        view: The quiet partner view.
        refused: The customer tenant's refusal.
        resource: The resource of the refused request.
        client_id: The client id of the refused request.

    Returns:
        ``refused``, for raising, with one sentence added: the partner has no saved sign-in
        for the client id, or, from a silent request to the partner tenant, whether the saved
        sign-in still works there.

    Raises:
        AuthError: If the request to the partner tenant failed in a way that is not Entra's
            refusal, such as a local error or a 5xx.
        NetworkError: If Entra ID could not be reached.
    """
    if refused.error is None:  # MSAL found nothing: no sign-in for this client id
        return _with_sentence(refused, "The partner has no saved sign-in for this application.")
    home_refusal = _home_refusal(view, resource, client_id)
    if home_refusal is None:
        return _with_sentence(
            refused, "The partner's saved sign-in still works; the customer tenant refused it."
        )
    reason = str(home_refusal).rstrip(". ")
    return _with_sentence(refused, f"The partner's saved sign-in no longer works: {reason}.")


def _sign_in_partner(
    view: AuthContext,
    refused: InteractionRequired,
    resource: str,
    client_id: str,
    *,
    reauthenticate: bool,
    seen: int,
) -> None:
    """Sign the partner in at the partner tenant, for the request the customer refused.

    Args:
        view: The partner view.
        refused: The customer tenant's refusal.
        resource: The resource of the refused request.
        client_id: The client id of the refused request.
        reauthenticate: Have Entra ask for the password again.
        seen: The home context's sign-in count before the refused request.

    Raises:
        InteractionRequired: ``refused``, caused by the sign-in's error, when the window was
            closed, cancelled or timed out, or Entra refused the sign-in.
        AuthError: A local error, or Entra failing the request itself, as it is.
        NetworkError: If Entra ID could not be reached.
    """
    try:
        view.home._sign_in_partner(client_id, resource, reauthenticate=reauthenticate, seen=seen)
    except AuthError as exc:
        if _raised_as_is(exc):
            raise
        raise refused from exc


def through_partner(
    view: AuthContext,
    scopes: list[str],
    client_id: str,
    claims: str | None,
    force_refresh: bool,
) -> AccessTokenInfo:
    """Get a token through a partner view, signing the partner in again where that helps.

    The request is tried as in any GDAP context. When the customer tenant refuses it with
    :class:`InteractionRequired`:

    - The partner has no sign-in for the client id: the partner signs in at the partner
      tenant, and the request is tried once more.
    - AADSTS 50078 or 70043, a sign-in the customer finds too old: the partner signs in again
      and enters the password, and the request is tried once more.
    - Any other refusal: the partner tenant is asked for a new token. If it refuses too, the
      partner's saved sign-in no longer works: the partner signs in again and enters the
      password, and the request is tried once more. If it issues the token, the customer
      tenant refused, and its refusal is raised.

    A partner sign-in newer than the one the request started with is used without a window
    (:meth:`AuthContext._sign_in_partner`). A quiet view (``_partner_signs_in`` false) never
    signs in: it raises the refusal, with a sentence saying what a partner sign-in would have
    had to fix (:func:`_quiet_refusal`).

    Args:
        view: The partner view.
        scopes: Scopes to request.
        client_id: The resolved client id.
        claims: Claims challenge to satisfy.
        force_refresh: Skip cached access tokens.

    Returns:
        The token with its expiry time and type.

    Raises:
        InteractionRequired: The customer tenant's refusal, when no sign-in helps, a quiet view
            would have to sign in, or the partner's window was closed, cancelled or timed out
            (then caused by the sign-in's error).
        ConsentRequired: If consent is missing in the customer tenant.
        AuthError: For any other failure, including a local error or a 5xx in the sign-in.
        NetworkError: If Entra ID could not be reached.
    """
    seen = view.home._sign_in_count(client_id)
    try:
        return view._acquire_once(scopes, client_id, claims, force_refresh, pick_account=False)
    except InteractionRequired as exc:
        refused = exc
    resource = _resource(scopes)
    if not view._partner_signs_in:
        raise _quiet_refusal(view, refused, resource, client_id)
    if refused.error is None:  # MSAL found nothing: no sign-in for this client id
        reauthenticate = False
    elif refused.error_codes & _TOO_OLD_CODES:
        reauthenticate = True
    else:
        home_refusal = _home_refusal(view, resource, client_id)
        if home_refusal is None:
            raise refused  # The partner tenant issues tokens: the customer tenant refused.
        # The saved sign-in no longer works. A plain sign-in could be answered by an access
        # token still cached at home, with no window; asking for the password cannot.
        reauthenticate = True
    _sign_in_partner(view, refused, resource, client_id, reauthenticate=reauthenticate, seen=seen)
    return view._acquire_once(scopes, client_id, claims, force_refresh, pick_account=False)
