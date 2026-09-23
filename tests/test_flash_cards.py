"""
Unit tests for flash card functionality.

This module tests the CardService at the service layer and flash card routes
via the Flask test client.

Requirements tested:
- 10.1–10.5: Study mode
- 4.6: Default is_public is False
- 12.5: Unauthenticated requests redirect to login
- 404 for non-existent resources
"""

import pytest
from app.models import db, Language, Deck, Card
from app.services.card_service import CardService
from app.services.user_service import UserService


# ------------------------------------------------------------------ #
#  Helpers
# ------------------------------------------------------------------ #

def _create_user(email='owner@example.com', password='password123'):
    """Create and return a test user."""
    return UserService.create_user(email=email, password=password, role='user')


def _login(client, email='owner@example.com', password='password123'):
    """Log in via the test client."""
    return client.post('/auth/login', data={
        'email': email,
        'password': password,
    })


def _setup_deck_with_cards(user_id, is_public=False, card_count=3):
    """Create a language → deck → cards hierarchy and return (language, deck, cards)."""
    lang = CardService.create_language(user_id, 'Spanish')
    deck = CardService.create_deck(
        language_id=lang.id,
        user_id=user_id,
        name='Basics',
        description='Basic vocabulary',
        is_public=is_public,
    )
    cards = []
    for i in range(card_count):
        card = CardService.create_card(
            deck_id=deck.id,
            user_id=user_id,
            front_text=f'front {i}',
            back_text=f'back {i}',
        )
        cards.append(card)
    return lang, deck, cards


# ------------------------------------------------------------------ #
#  Service-layer tests
# ------------------------------------------------------------------ #

class TestStudyModeService:
    """Tests for study mode at the service layer."""

    def test_study_returns_cards_for_owned_deck(self, app):
        """Study mode returns all cards for a deck owned by the user."""
        with app.app_context():
            user = _create_user()
            lang, deck, created_cards = _setup_deck_with_cards(user.id)

            study_deck = CardService.get_deck_for_study(deck.id, user.id)
            cards = CardService.get_cards_for_deck(deck.id, user.id)

            assert study_deck is not None
            assert study_deck.id == deck.id
            assert len(cards) == len(created_cards)
            assert {c.front_text for c in cards} == {c.front_text for c in created_cards}

    def test_study_returns_cards_for_public_deck(self, app):
        """Any authenticated user can study a public deck."""
        with app.app_context():
            owner = _create_user('owner@example.com')
            other = _create_user('other@example.com')
            _lang, deck, created_cards = _setup_deck_with_cards(
                owner.id, is_public=True,
            )

            study_deck = CardService.get_deck_for_study(deck.id, other.id)
            cards = CardService.get_cards_for_deck(deck.id, other.id)

            assert study_deck is not None
            assert study_deck.id == deck.id
            assert len(cards) == len(created_cards)

    def test_empty_deck_study_returns_empty_list(self, app):
        """Studying an empty deck returns an empty card list."""
        with app.app_context():
            user = _create_user()
            _lang, deck, _cards = _setup_deck_with_cards(user.id, card_count=0)

            study_deck = CardService.get_deck_for_study(deck.id, user.id)
            cards = CardService.get_cards_for_deck(deck.id, user.id)

            assert study_deck is not None
            assert cards == []

    def test_default_is_public_false(self, app):
        """A newly created deck has is_public set to False by default."""
        with app.app_context():
            user = _create_user()
            lang = CardService.create_language(user.id, 'French')
            deck = CardService.create_deck(
                language_id=lang.id,
                user_id=user.id,
                name='Greetings',
            )
            assert deck.is_public is False


# ------------------------------------------------------------------ #
#  Route-level tests
# ------------------------------------------------------------------ #

class TestStudyModeRoute:
    """Tests for the study route via Flask test client."""

    def test_study_route_returns_cards_for_owned_deck(self, client, app):
        """GET /cards/decks/<id>/study returns 200 with card data for the owner."""
        with app.app_context():
            user = _create_user()
            _lang, deck, cards = _setup_deck_with_cards(user.id)
            deck_id = deck.id

        _login(client)
        response = client.get(f'/cards/decks/{deck_id}/study')

        assert response.status_code == 200
        # The study template renders cards as JSON for the JS flip UI
        assert b'front 0' in response.data
        assert b'back 0' in response.data

    def test_study_route_returns_cards_for_public_deck(self, client, app):
        """GET /cards/decks/<id>/study returns 200 for a public deck viewed by another user."""
        with app.app_context():
            owner = _create_user('owner@example.com')
            _create_user('viewer@example.com')
            _lang, deck, _cards = _setup_deck_with_cards(owner.id, is_public=True)
            deck_id = deck.id

        _login(client, 'viewer@example.com')
        response = client.get(f'/cards/decks/{deck_id}/study')

        assert response.status_code == 200
        assert b'front 0' in response.data

    def test_study_route_empty_deck(self, client, app):
        """GET /cards/decks/<id>/study returns 200 with empty-deck message when no cards."""
        with app.app_context():
            user = _create_user()
            _lang, deck, _cards = _setup_deck_with_cards(user.id, card_count=0)
            deck_id = deck.id

        _login(client)
        response = client.get(f'/cards/decks/{deck_id}/study')

        assert response.status_code == 200
        # The template should indicate the deck is empty
        assert b'no cards' in response.data.lower() or b'empty' in response.data.lower()


class TestUnauthenticatedRedirect:
    """Unauthenticated requests to flash card routes redirect to login."""

    @pytest.mark.parametrize('url', [
        '/cards/',
        '/cards/languages/create',
        '/cards/languages/1',
        '/cards/languages/1/edit',
        '/cards/decks/1',
        '/cards/decks/1/study',
        '/cards/decks/1/edit',
        '/cards/decks/1/cards/create',
        '/cards/cards/1/edit',
        '/cards/public',
    ])
    def test_unauthenticated_redirects_to_login(self, client, url):
        """All flash card GET routes redirect unauthenticated users to login."""
        response = client.get(url, follow_redirects=False)
        assert response.status_code == 302
        assert '/auth/login' in response.location


class TestNotFoundResources:
    """404 responses for non-existent language, deck, and card IDs."""

    def test_language_detail_404(self, client, app):
        """GET /cards/languages/99999 returns 404 for non-existent language."""
        with app.app_context():
            user = _create_user()
        _login(client)
        response = client.get('/cards/languages/99999')
        assert response.status_code == 404

    def test_deck_detail_404(self, client, app):
        """GET /cards/decks/99999 returns 404 for non-existent deck."""
        with app.app_context():
            user = _create_user()
        _login(client)
        response = client.get('/cards/decks/99999')
        assert response.status_code == 404

    def test_study_deck_404(self, client, app):
        """GET /cards/decks/99999/study returns 404 for non-existent deck."""
        with app.app_context():
            user = _create_user()
        _login(client)
        response = client.get('/cards/decks/99999/study')
        assert response.status_code == 404

    def test_edit_card_404(self, client, app):
        """GET /cards/cards/99999/edit returns 404 for non-existent card."""
        with app.app_context():
            user = _create_user()
        _login(client)
        response = client.get('/cards/cards/99999/edit')
        assert response.status_code == 404

    def test_edit_language_404(self, client, app):
        """GET /cards/languages/99999/edit returns 404 for non-existent language."""
        with app.app_context():
            user = _create_user()
        _login(client)
        response = client.get('/cards/languages/99999/edit')
        assert response.status_code == 404

    def test_edit_deck_404(self, client, app):
        """GET /cards/decks/99999/edit returns 404 for non-existent deck."""
        with app.app_context():
            user = _create_user()
        _login(client)
        response = client.get('/cards/decks/99999/edit')
        assert response.status_code == 404
