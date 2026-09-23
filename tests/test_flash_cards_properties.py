"""
Property-based tests for flash card functionality.

This module uses Hypothesis to test universal properties of the flash card
system across randomly generated inputs. Tests operate at the service layer
(CardService) using SQLite in-memory (TestingConfig).

**Validates: Requirements 1.1–1.5, 2.1–2.3, 3.1–3.4, 6.1–6.3, 7.2–7.4,
8.3, 9.1–9.3, 11.1–11.6, 12.1–12.3, 13.1, 13.3**

Properties tested:
- Property 1: Language creation produces a correctly associated Language
- Property 2: Language name validation rejects invalid lengths
- Property 3: Duplicate language name per user is rejected
- Property 4: Language listing returns exactly the user's languages
- Property 5: Cascade delete removes all descendants
- Property 6: Ownership enforcement on write operations
- Property 7: Private deck isolation
- Property 8: Public deck access for any authenticated user
- Property 9: Public decks listing completeness
- Property 10: Card text validation
- Property 11: Sanitization round-trip
- Property 12: Edit operations update correct fields
"""

import pytest
import uuid
from hypothesis import given, strategies as st, settings, HealthCheck

from app import create_app
from app.models import db, User, Language, Deck, Card
from app.services.card_service import CardService
from app.utils.sanitization import sanitize_string


# ---------------------------------------------------------------------------
#  Hypothesis strategies
# ---------------------------------------------------------------------------

valid_lang_names = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N", "P", "S")),
    min_size=1,
    max_size=100,
).filter(lambda s: len(s.strip()) > 0)

valid_deck_names = valid_lang_names

valid_card_texts = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N", "P", "S")),
    min_size=1,
    max_size=500,
).filter(lambda s: len(s.strip()) > 0)

# Invalid names: empty or whitespace-only
invalid_lang_names = st.one_of(
    st.just(""),
    st.text(alphabet=st.just(" "), min_size=1, max_size=10),
)

# Invalid card texts: empty or whitespace-only
invalid_card_texts = st.one_of(
    st.just(""),
    st.text(alphabet=st.just(" "), min_size=1, max_size=10),
)

valid_descriptions = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N", "P", "S")),
    min_size=0,
    max_size=500,
)


# ---------------------------------------------------------------------------
#  Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def app():
    """Create a fresh test Flask application for each test function."""
    application = create_app("testing")
    ctx = application.app_context()
    ctx.push()
    db.create_all()
    yield application
    db.session.remove()
    db.drop_all()
    ctx.pop()


# ---------------------------------------------------------------------------
#  Helpers — fast user creation (bypass bcrypt for speed)
# ---------------------------------------------------------------------------

_counter = 0


def _unique_email():
    global _counter
    _counter += 1
    return f"u{_counter}_{uuid.uuid4().hex[:6]}@test.com"


def _make_user():
    """Create a user directly via ORM (skip bcrypt for speed) and return id."""
    user = User(
        email=_unique_email(),
        password_hash="fakehash",
        role="user",
    )
    db.session.add(user)
    db.session.flush()
    return user.id


def _cleanup():
    """Delete all flash-card data and users between Hypothesis examples."""
    Card.query.delete()
    Deck.query.delete()
    Language.query.delete()
    User.query.delete()
    db.session.commit()


# ===========================================================================
#  Task 8.1 — Properties 1–3
# ===========================================================================


class TestLanguageCreationProperties:
    """Property-based tests for language creation (Properties 1–3)."""

    # Feature: flash-cards, Property 1: Language creation produces a correctly associated Language
    @given(name=valid_lang_names)
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_language_creation_associates_correctly(self, app, name):
        """
        P1 — For any authenticated user and any valid language name,
        creating a language SHALL produce a Language record where
        language.user_id equals the creating user's id,
        language.name equals the sanitized input name,
        and language.created_at is non-null.

        **Validates: Requirements 1.1, 1.5**
        """
        user_id = _make_user()
        lang = CardService.create_language(user_id, name)

        assert lang.user_id == user_id
        assert lang.name == sanitize_string(name, max_length=100)
        assert lang.created_at is not None

        _cleanup()

    # Feature: flash-cards, Property 2: Language name validation rejects invalid lengths
    @given(name=invalid_lang_names)
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_language_name_validation_rejects_invalid(self, app, name):
        """
        P2 (negative) — For any string that is empty or whitespace-only,
        attempting to create a Language with that name SHALL be rejected.

        **Validates: Requirements 1.2, 1.3**
        """
        user_id = _make_user()
        with pytest.raises(ValueError):
            CardService.create_language(user_id, name)
        _cleanup()

    # Feature: flash-cards, Property 2: Language name validation accepts valid lengths
    @given(name=valid_lang_names)
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_language_name_validation_accepts_valid(self, app, name):
        """
        P2 (positive) — For any string between 1 and 100 characters
        (after stripping), creation SHALL succeed.

        **Validates: Requirements 1.2, 1.3**
        """
        user_id = _make_user()
        lang = CardService.create_language(user_id, name)
        assert lang is not None
        assert lang.id is not None
        _cleanup()

    # Feature: flash-cards, Property 3: Duplicate language name per user is rejected
    @given(name=valid_lang_names)
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_duplicate_language_name_rejected(self, app, name):
        """
        P3 — For any user and any language name, if a Language with that
        name already exists for that user, creating another with the same
        name SHALL be rejected. Creating a Language with the same name
        for a different user SHALL succeed.

        **Validates: Requirements 1.4, 3.2**
        """
        user_a = _make_user()
        user_b = _make_user()

        CardService.create_language(user_a, name)

        with pytest.raises(ValueError):
            CardService.create_language(user_a, name)

        lang_b = CardService.create_language(user_b, name)
        assert lang_b is not None
        assert lang_b.user_id == user_b

        _cleanup()


# ===========================================================================
#  Task 8.2 — Properties 4–5
# ===========================================================================


class TestLanguageListingAndCascadeProperties:
    """Property-based tests for language listing and cascade delete (Properties 4–5)."""

    # Feature: flash-cards, Property 4: Language listing returns exactly the user's languages
    @given(names=st.lists(valid_lang_names, min_size=0, max_size=5, unique_by=lambda s: s.strip()))
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_language_listing_returns_only_user_languages(self, app, names):
        """
        P4 — For any user who owns N languages,
        get_languages_for_user(user_id) SHALL return exactly those N
        languages and no languages owned by other users.

        **Validates: Requirements 2.1, 2.2, 2.3**
        """
        user_a = _make_user()
        user_b = _make_user()

        for n in names:
            CardService.create_language(user_a, n)

        CardService.create_language(user_b, "OtherLang")

        result = CardService.get_languages_for_user(user_a)
        result_names = {lang.name for lang in result}
        expected_names = {sanitize_string(n, max_length=100) for n in names}

        assert len(result) == len(names)
        assert result_names == expected_names
        assert all(lang.user_id == user_a for lang in result)

        _cleanup()

    # Feature: flash-cards, Property 5: Cascade delete removes all descendants
    @given(
        num_decks=st.integers(min_value=0, max_value=3),
        cards_per_deck=st.integers(min_value=0, max_value=3),
    )
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_cascade_delete_removes_descendants(self, app, num_decks, cards_per_deck):
        """
        P5 — For any Language with D decks and C total cards across those
        decks, deleting the Language SHALL result in all D decks and all C
        cards being removed from the database.

        **Validates: Requirements 3.3, 6.2**
        """
        user_id = _make_user()

        lang = CardService.create_language(user_id, "CascadeLang")
        deck_ids = []
        card_ids = []

        for i in range(num_decks):
            deck = CardService.create_deck(
                language_id=lang.id,
                user_id=user_id,
                name=f"Deck{i}",
            )
            deck_ids.append(deck.id)
            for j in range(cards_per_deck):
                card = CardService.create_card(
                    deck_id=deck.id,
                    user_id=user_id,
                    front_text=f"front{i}_{j}",
                    back_text=f"back{i}_{j}",
                )
                card_ids.append(card.id)

        lang_id = lang.id
        CardService.delete_language(lang_id, user_id)

        assert db.session.get(Language, lang_id) is None
        for did in deck_ids:
            assert db.session.get(Deck, did) is None
        for cid in card_ids:
            assert db.session.get(Card, cid) is None

        _cleanup()


# ===========================================================================
#  Task 8.3 — Properties 6–8
# ===========================================================================


class TestOwnershipAndAccessProperties:
    """Property-based tests for ownership enforcement and access control (Properties 6–8)."""

    # Feature: flash-cards, Property 6: Ownership enforcement on write operations
    @given(
        operation=st.sampled_from([
            "edit_language", "delete_language",
            "edit_deck", "delete_deck",
            "edit_card", "delete_card",
        ]),
    )
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_non_owner_cannot_write(self, app, operation):
        """
        P6 — For any resource (Language, Deck, or Card) owned by user A,
        and for any different user B, attempting to edit or delete that
        resource as user B SHALL raise a PermissionError. The resource
        SHALL remain unchanged after the rejected operation.

        **Validates: Requirements 3.4, 5.3, 6.3, 9.3, 11.6, 12.1, 12.2**
        """
        owner_id = _make_user()
        intruder_id = _make_user()

        lang = CardService.create_language(owner_id, "OwnerLang")
        deck = CardService.create_deck(
            language_id=lang.id,
            user_id=owner_id,
            name="OwnerDeck",
            description="desc",
            is_public=False,
        )
        card = CardService.create_card(
            deck_id=deck.id,
            user_id=owner_id,
            front_text="front",
            back_text="back",
        )

        orig_lang_name = lang.name
        orig_deck_name = deck.name
        orig_card_front = card.front_text

        with pytest.raises(PermissionError):
            if operation == "edit_language":
                CardService.update_language(lang.id, intruder_id, "Hacked")
            elif operation == "delete_language":
                CardService.delete_language(lang.id, intruder_id)
            elif operation == "edit_deck":
                CardService.update_deck(deck.id, intruder_id, "Hacked", "", False)
            elif operation == "delete_deck":
                CardService.delete_deck(deck.id, intruder_id)
            elif operation == "edit_card":
                CardService.update_card(card.id, intruder_id, "Hacked", "Hacked")
            elif operation == "delete_card":
                CardService.delete_card(card.id, intruder_id)

        db.session.expire_all()
        assert db.session.get(Language, lang.id).name == orig_lang_name
        assert db.session.get(Deck, deck.id).name == orig_deck_name
        assert db.session.get(Card, card.id).front_text == orig_card_front

        _cleanup()

    # Feature: flash-cards, Property 7: Private deck isolation
    @given(deck_name=valid_deck_names)
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_private_deck_not_readable_by_non_owner(self, app, deck_name):
        """
        P7 — For any Deck where is_public is False, and for any user who
        does not own the deck's parent Language, attempting to read the
        deck's detail or its cards SHALL raise a PermissionError.

        **Validates: Requirements 8.3, 12.2**
        """
        owner_id = _make_user()
        other_id = _make_user()

        lang = CardService.create_language(owner_id, "PrivLang")
        deck = CardService.create_deck(
            language_id=lang.id,
            user_id=owner_id,
            name=deck_name,
            is_public=False,
        )

        with pytest.raises(PermissionError):
            CardService.get_deck(deck.id, other_id)

        with pytest.raises(PermissionError):
            CardService.get_cards_for_deck(deck.id, other_id)

        _cleanup()

    # Feature: flash-cards, Property 8: Public deck access for any authenticated user
    @given(deck_name=valid_deck_names)
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_public_deck_readable_by_any_user(self, app, deck_name):
        """
        P8 — For any Deck where is_public is True, and for any
        authenticated user (owner or not), reading the deck's cards
        and accessing study mode SHALL succeed and return the correct
        card data.

        **Validates: Requirements 11.1, 11.4, 11.5, 12.3**
        """
        owner_id = _make_user()
        other_id = _make_user()

        lang = CardService.create_language(owner_id, "PubLang")
        deck = CardService.create_deck(
            language_id=lang.id,
            user_id=owner_id,
            name=deck_name,
            is_public=True,
        )
        CardService.create_card(
            deck_id=deck.id,
            user_id=owner_id,
            front_text="hello",
            back_text="world",
        )

        # Other user can read the deck
        read_deck = CardService.get_deck(deck.id, other_id)
        assert read_deck is not None
        assert read_deck.id == deck.id

        # Other user can read cards
        cards = CardService.get_cards_for_deck(deck.id, other_id)
        assert len(cards) == 1
        assert cards[0].front_text == "hello"

        # Other user can access study mode
        study_deck = CardService.get_deck_for_study(deck.id, other_id)
        assert study_deck is not None
        assert study_deck.id == deck.id

        # Owner can also read
        owner_deck = CardService.get_deck(deck.id, owner_id)
        assert owner_deck is not None

        _cleanup()


# ===========================================================================
#  Task 8.4 — Properties 9–12
# ===========================================================================


class TestPublicListingValidationAndEditProperties:
    """Property-based tests for public listing, validation, sanitization, and edits (Properties 9–12)."""

    # Feature: flash-cards, Property 9: Public decks listing completeness
    @given(
        public_flags=st.lists(st.booleans(), min_size=1, max_size=5),
    )
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_public_decks_listing_complete(self, app, public_flags):
        """
        P9 — For any set of Decks in the database, get_public_decks()
        SHALL return exactly those Decks where is_public is True.

        **Validates: Requirements 11.2, 11.3**
        """
        user_id = _make_user()

        lang = CardService.create_language(user_id, "ListLang")
        created_deck_ids = []
        expected_public_ids = set()

        for i, is_pub in enumerate(public_flags):
            deck = CardService.create_deck(
                language_id=lang.id,
                user_id=user_id,
                name=f"ListDeck{i}",
                is_public=is_pub,
            )
            created_deck_ids.append(deck.id)
            if is_pub:
                expected_public_ids.add(deck.id)

        public_decks = CardService.get_public_decks()
        created_set = set(created_deck_ids)
        our_public = {d.id for d in public_decks if d.id in created_set}

        assert our_public == expected_public_ids

        _cleanup()

    # Feature: flash-cards, Property 10: Card text validation
    @given(text=invalid_card_texts)
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_card_text_validation_rejects_invalid(self, app, text):
        """
        P10 (negative) — For any string that is empty or whitespace-only,
        attempting to create a Card with that string as front_text or
        back_text SHALL be rejected.

        **Validates: Requirements 7.2, 7.3, 7.4**
        """
        user_id = _make_user()

        lang = CardService.create_language(user_id, "CardValLang")
        deck = CardService.create_deck(
            language_id=lang.id,
            user_id=user_id,
            name="CardValDeck",
        )

        with pytest.raises(ValueError):
            CardService.create_card(
                deck_id=deck.id,
                user_id=user_id,
                front_text=text,
                back_text="valid back",
            )

        with pytest.raises(ValueError):
            CardService.create_card(
                deck_id=deck.id,
                user_id=user_id,
                front_text="valid front",
                back_text=text,
            )

        _cleanup()

    # Feature: flash-cards, Property 10: Card text validation accepts valid text
    @given(front=valid_card_texts, back=valid_card_texts)
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_card_text_validation_accepts_valid(self, app, front, back):
        """
        P10 (positive) — For any string between 1 and 500 characters
        (after stripping), the operation SHALL succeed.

        **Validates: Requirements 7.2, 7.3, 7.4**
        """
        user_id = _make_user()

        lang = CardService.create_language(user_id, "CardOkLang")
        deck = CardService.create_deck(
            language_id=lang.id,
            user_id=user_id,
            name="CardOkDeck",
        )
        card = CardService.create_card(
            deck_id=deck.id,
            user_id=user_id,
            front_text=front,
            back_text=back,
        )
        assert card is not None
        assert card.id is not None

        _cleanup()

    # Feature: flash-cards, Property 11: Sanitization round-trip
    @given(name=valid_lang_names)
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_sanitization_round_trip(self, app, name):
        """
        P11 — For any valid text input, the value stored in the database
        SHALL equal sanitize_string(input, max_length).

        **Validates: Requirements 13.1, 13.3**
        """
        user_id = _make_user()

        lang = CardService.create_language(user_id, name)
        expected_name = sanitize_string(name, max_length=100)
        assert lang.name == expected_name

        deck = CardService.create_deck(
            language_id=lang.id,
            user_id=user_id,
            name=name,
            description=name,
        )
        assert deck.name == sanitize_string(name, max_length=100)
        assert deck.description == sanitize_string(name, max_length=500)

        card = CardService.create_card(
            deck_id=deck.id,
            user_id=user_id,
            front_text=name,
            back_text=name,
        )
        assert card.front_text == sanitize_string(name, max_length=500)
        assert card.back_text == sanitize_string(name, max_length=500)

        _cleanup()

    # Feature: flash-cards, Property 12: Edit operations update correct fields — Language
    @given(new_lang_name=valid_lang_names)
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_edit_language_updates_correct_fields(self, app, new_lang_name):
        """
        P12 (language) — For any Language and new valid name, updating
        SHALL change only the name. The entity's id and created_at
        SHALL remain unchanged.

        **Validates: Requirements 3.1, 6.1, 9.1**
        """
        user_id = _make_user()

        lang = CardService.create_language(user_id, "OrigLang")
        lang_id = lang.id
        lang_created = lang.created_at

        CardService.update_language(lang.id, user_id, new_lang_name)
        db.session.expire_all()
        fresh_lang = db.session.get(Language, lang_id)
        assert fresh_lang.id == lang_id
        assert fresh_lang.created_at == lang_created
        assert fresh_lang.name == sanitize_string(new_lang_name, max_length=100)

        _cleanup()

    # Feature: flash-cards, Property 12: Edit operations update correct fields — Deck
    @given(
        new_deck_name=valid_deck_names,
        new_desc=valid_descriptions,
        new_public=st.booleans(),
    )
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_edit_deck_updates_correct_fields(self, app, new_deck_name, new_desc, new_public):
        """
        P12 (deck) — For any Deck and new valid name/description/is_public
        values, updating SHALL change exactly those three fields. The
        entity's id and created_at SHALL remain unchanged.

        **Validates: Requirements 3.1, 6.1, 9.1**
        """
        user_id = _make_user()

        lang = CardService.create_language(user_id, "DeckEditLang")
        deck = CardService.create_deck(
            language_id=lang.id,
            user_id=user_id,
            name="OrigDeck",
            description="orig desc",
            is_public=False,
        )
        deck_id = deck.id
        deck_created = deck.created_at

        CardService.update_deck(deck.id, user_id, new_deck_name, new_desc, new_public)
        db.session.expire_all()
        fresh_deck = db.session.get(Deck, deck_id)
        assert fresh_deck.id == deck_id
        assert fresh_deck.created_at == deck_created
        assert fresh_deck.name == sanitize_string(new_deck_name, max_length=100)
        expected_desc = sanitize_string(new_desc, max_length=500) if new_desc else None
        assert fresh_deck.description == expected_desc
        assert fresh_deck.is_public == new_public

        _cleanup()

    # Feature: flash-cards, Property 12: Edit operations update correct fields — Card
    @given(new_front=valid_card_texts, new_back=valid_card_texts)
    @settings(
        max_examples=100,
        deadline=2000,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_edit_card_updates_correct_fields(self, app, new_front, new_back):
        """
        P12 (card) — For any Card and new valid front_text/back_text,
        updating SHALL change exactly those two fields. The entity's id
        and created_at SHALL remain unchanged.

        **Validates: Requirements 3.1, 6.1, 9.1**
        """
        user_id = _make_user()

        lang = CardService.create_language(user_id, "CardEditLang")
        deck = CardService.create_deck(
            language_id=lang.id,
            user_id=user_id,
            name="CardEditDeck",
        )
        card = CardService.create_card(
            deck_id=deck.id,
            user_id=user_id,
            front_text="orig front",
            back_text="orig back",
        )
        card_id = card.id
        card_created = card.created_at

        CardService.update_card(card.id, user_id, new_front, new_back)
        db.session.expire_all()
        fresh_card = db.session.get(Card, card_id)
        assert fresh_card.id == card_id
        assert fresh_card.created_at == card_created
        assert fresh_card.front_text == sanitize_string(new_front, max_length=500)
        assert fresh_card.back_text == sanitize_string(new_back, max_length=500)

        _cleanup()
