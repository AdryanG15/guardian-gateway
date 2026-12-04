from __future__ import annotations

import pytest

from app.sanitizer import (
    REDACTED_CARD,
    REDACTED_EMAIL,
    REDACTED_SSN,
    Sanitizer,
)


@pytest.fixture
def sanitizer() -> Sanitizer:
    return Sanitizer(max_length=4000)


def test_redacts_email(sanitizer: Sanitizer) -> None:
    result = sanitizer.sanitize("Write to alice.smith+tag@example.co.uk please")
    assert result.text == f"Write to {REDACTED_EMAIL} please"
    assert result.counts == {"email": 1}


def test_redacts_spaced_card(sanitizer: Sanitizer) -> None:
    result = sanitizer.sanitize("My card is 4111 1111 1111 1111, thanks")
    assert result.text == f"My card is {REDACTED_CARD}, thanks"
    assert result.counts == {"credit_card": 1}
    assert REDACTED_SSN not in result.text


def test_redacts_dashed_and_bare_card(sanitizer: Sanitizer) -> None:
    dashed = sanitizer.sanitize("4111-1111-1111-1111")
    bare = sanitizer.sanitize("5500005555555559")
    assert dashed.text == REDACTED_CARD
    assert bare.text == REDACTED_CARD
    assert dashed.counts == {"credit_card": 1}
    assert bare.counts == {"credit_card": 1}


def test_redacts_ssn_formats(sanitizer: Sanitizer) -> None:
    assert sanitizer.sanitize("SSN 123-45-6789").text == f"SSN {REDACTED_SSN}"
    assert sanitizer.sanitize("SSN 123 45 6789").text == f"SSN {REDACTED_SSN}"
    assert sanitizer.sanitize("SSN 123456789").text == f"SSN {REDACTED_SSN}"


def test_combined_and_counts(sanitizer: Sanitizer) -> None:
    message = (
        "Contact a@b.com or c@d.org, card 4111 1111 1111 1111, "
        "ssn 123-45-6789 and backup 987654321."
    )
    result = sanitizer.sanitize(message)
    assert result.text.count(REDACTED_EMAIL) == 2
    assert result.text.count(REDACTED_CARD) == 1
    assert result.text.count(REDACTED_SSN) == 2
    assert result.counts == {"email": 2, "credit_card": 1, "ssn": 2}
    assert result.total_redactions == 5
    assert "a@b.com" not in result.text
    assert "4111" not in result.text
    assert "123-45-6789" not in result.text


def test_benign_text_untouched(sanitizer: Sanitizer) -> None:
    message = "Order 42 ships on 2026-12-03. Call 555-1234 for details."
    result = sanitizer.sanitize(message)
    assert result.text == message
    assert result.counts == {}


def test_zero_width_evasion_blocked(sanitizer: Sanitizer) -> None:
    result = sanitizer.sanitize("4111\u200b1111\u200c1111\u200d1111")
    assert result.text == REDACTED_CARD
    assert result.counts == {"credit_card": 1}


def test_fullwidth_and_arabic_digits_normalised(sanitizer: Sanitizer) -> None:
    fullwidth = sanitizer.sanitize("４１１１１１１１１１１１１１１１")
    arabic = sanitizer.sanitize("SSN ١٢٣٤٥٦٧٨٩")
    assert fullwidth.text == REDACTED_CARD
    assert arabic.text == f"SSN {REDACTED_SSN}"


def test_idempotent(sanitizer: Sanitizer) -> None:
    once = sanitizer.sanitize("a@b.com 4111 1111 1111 1111 123-45-6789")
    twice = sanitizer.sanitize(once.text)
    assert once.text == twice.text
    assert twice.counts == {}


def test_email_not_eaten_by_card_or_ssn(sanitizer: Sanitizer) -> None:
    result = sanitizer.sanitize("user123456789@example.com")
    assert result.text == REDACTED_EMAIL
    assert result.counts == {"email": 1}


def test_two_cards_not_merged(sanitizer: Sanitizer) -> None:
    result = sanitizer.sanitize("4111111111111111 and 5500005555555559")
    assert result.text == f"{REDACTED_CARD} and {REDACTED_CARD}"
    assert result.counts == {"credit_card": 2}
