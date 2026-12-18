"""Tests for the helpers that combine and classify errors in the GDAP fallback."""

from __future__ import annotations

import pytest

from azure_auth.auth.errors import (
    AccountSelectionRequired,
    AuthError,
    BrokerUnavailable,
    CacheEncryptionUnavailable,
    ConsentRequired,
    InteractionRequired,
    KeyringLocked,
    refused_by_entra,
    with_partner_error,
)
from azure_auth.errors import NetworkError

pytestmark = pytest.mark.unit


def entra_answer(error: AuthError, *, error_name: str) -> AuthError:
    """Set the field an Entra answer fills on an error, as ``with_entra_answer`` does.

    Args:
        error: The error.
        error_name: The OAuth error to record.

    Returns:
        The same error.
    """
    error.error = error_name
    return error


def test_a_combined_error_keeps_its_class_and_holds_the_partner_error() -> None:
    """The customer error is raised as it is, with the partner's error attached."""
    partner = ConsentRequired("no consent", tenant_id="t")
    customer = InteractionRequired("closed", tenant_id="t")
    combined = with_partner_error(customer, partner)
    assert combined is customer
    assert combined.partner_error is partner
    assert str(combined) == "partner: no consent; customer: closed"


def test_errors_without_a_fallback_have_no_partner_error() -> None:
    """A plain error has no partner error."""
    assert AuthError("x").partner_error is None


@pytest.mark.parametrize(
    ("error", "refused"),
    [
        (InteractionRequired("x", tenant_id="t"), True),
        (ConsentRequired("x", tenant_id="t"), True),
        (entra_answer(AuthError("x"), error_name="invalid_grant"), True),
        (AuthError("Entra ID failed a token request: 503"), False),
        (KeyringLocked("x"), False),
        (CacheEncryptionUnavailable("x"), False),
        (BrokerUnavailable("x"), False),
        (AccountSelectionRequired("x"), False),
        (NetworkError("x"), False),
    ],
)
def test_only_entras_refusals_lead_to_the_fallback(error: Exception, refused: bool) -> None:
    """Entra's refusals lead to the fallback; local and network errors are raised."""
    assert refused_by_entra(error) is refused
