"""
Integration tests for flash card routes.

End-to-end route tests using the Flask test client that exercise the full
request → route → service → model → database → template pipeline.

Test scenarios:
1. Full CRUD flow: create language → create deck → create cards → study → delete
2. Public deck sharing flow: user A creates public deck → user B views and studies it
3. Ownership enforcement via HTTP: user B gets 403 on user A's private resources
4. Form validation errors render correctly in templates
5. Sidebar navigation includes flash cards links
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
    """Log in via the test client and return the response."""
    return client.post('/auth/login', data={
        'email': email,
        'password': password,
    }, follow_redirects=True)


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


def _get_csrf_token(response):
    """Extract a CSRF token from a rendered form page.

    Looks for the hidden input named csrf_token in the response HTML.
    Returns the token value or an empty string if not found.
    """
    data = response.data.decode()
    marker = 'name="csrf_token"'
    idx = data.find(marker)
    if idx == -1:
        return ''
    # Find the value attribute near the marker
    value_start = data.find('value="', idx) + len('value="')
    value_end = data.find('"', value_start)
    return data[value_start:value_end]


# ------------------------------------------------------------------ #
#  1. Full CRUD Flow
# ------------------------------------------------------------------ #

class TestFullCRUDFlow:
    """End-to-end: create language → create deck → create cards → study → delete."""

    def test_full_lifecycle(self, client, app):
        """Walk through the entire flash card lifecycle via HTTP."""
        with app.app_context():
            user = _create_user()

        _login(client)

        # --- Create language ---
        resp = client.get('/cards/languages/create')
        assert resp.status_code == 200
        csrf = _get_csrf_token(resp)

        resp = client.post('/cards/languages/create', data={
            'csrf_token': csrf,
            'name': 'French',
            'submit': 'Save',
        }, follow_redirects=True)
        assert resp.status_code == 200
        assert b'French' in resp.data

        with app.app_context():
            lang = Language.query.filter_by(name='French').first()
            assert lang is not None
            language_id = lang.id

        # --- View language detail ---
        resp = client.get(f'/cards/languages/{language_id}')
        assert resp.status_code == 200
        assert b'French' in resp.data

        # --- Create deck ---
        resp = client.get(f'/cards/languages/{language_id}/decks/create')
        assert resp.status_code == 200
        csrf = _get_csrf_token(resp)

        resp = client.post(f'/cards/languages/{language_id}/decks/create', data={
            'csrf_token': csrf,
            'name': 'Greetings',
            'description': 'Common greetings',
            'is_public': '',
            'submit': 'Save',
        }, follow_redirects=True)
        assert resp.status_code == 200
        assert b'Greetings' in resp.data

        with app.app_context():
            deck = Deck.query.filter_by(name='Greetings').first()
            assert deck is not None
            deck_id = deck.id

        # --- View deck detail ---
        resp = client.get(f'/cards/decks/{deck_id}')
        assert resp.status_code == 200
        assert b'Greetings' in resp.data

        # --- Create cards ---
        resp = client.get(f'/cards/decks/{deck_id}/cards/create')
        assert resp.status_code == 200
        csrf = _get_csrf_token(resp)

        resp = client.post(f'/cards/decks/{deck_id}/cards/create', data={
            'csrf_token': csrf,
            'front_text': 'Bonjour',
            'back_text': 'Hello',
            'submit': 'Save',
        }, follow_redirects=True)
        assert resp.status_code == 200
        assert b'Bonjour' in resp.data

        # Create a second card
        resp = client.get(f'/cards/decks/{deck_id}/cards/create')
        csrf = _get_csrf_token(resp)

        resp = client.post(f'/cards/decks/{deck_id}/cards/create', data={
            'csrf_token': csrf,
            'front_text': 'Merci',
            'back_text': 'Thank you',
            'submit': 'Save',
        }, follow_redirects=True)
        assert resp.status_code == 200
        assert b'Merci' in resp.data

        # --- Study mode ---
        resp = client.get(f'/cards/decks/{deck_id}/study')
        assert resp.status_code == 200
        assert b'Bonjour' in resp.data
        assert b'Hello' in resp.data

        # --- Delete card ---
        with app.app_context():
            card = Card.query.filter_by(front_text='Merci').first()
            card_id = card.id

        resp = client.get(f'/cards/decks/{deck_id}/cards/create')
        csrf = _get_csrf_token(resp)

        resp = client.post(f'/cards/cards/{card_id}/delete', data={
            'csrf_token': csrf,
        }, follow_redirects=True)
        assert resp.status_code == 200

        with app.app_context():
            assert Card.query.get(card_id) is None

        # --- Delete deck ---
        resp = client.get(f'/cards/decks/{deck_id}')
        csrf = _get_csrf_token(resp)

        resp = client.post(f'/cards/decks/{deck_id}/delete', data={
            'csrf_token': csrf,
        }, follow_redirects=True)
        assert resp.status_code == 200

        with app.app_context():
            assert Deck.query.get(deck_id) is None

        # --- Delete language ---
        resp = client.get(f'/cards/languages/{language_id}')
        # Language detail may 404 if deck delete redirected; get csrf from index
        resp = client.get('/cards/')
        csrf = _get_csrf_token(resp) if b'csrf_token' in resp.data else ''
        # Use a form page to get a valid csrf token
        resp = client.get('/cards/languages/create')
        csrf = _get_csrf_token(resp)

        resp = client.post(f'/cards/languages/{language_id}/delete', data={
            'csrf_token': csrf,
        }, follow_redirects=True)
        assert resp.status_code == 200

        with app.app_context():
            assert Language.query.get(language_id) is None
            # Cascade: all cards should also be gone
            assert Card.query.filter_by(front_text='Bonjour').first() is None


# ------------------------------------------------------------------ #
#  2. Public Deck Sharing Flow
# ------------------------------------------------------------------ #

class TestPublicDeckSharingFlow:
    """User A creates a public deck; user B can view and study it."""

    def test_public_deck_visible_to_other_user(self, client, app):
        """User B can see user A's public deck on the public decks page."""
        with app.app_context():
            user_a = _create_user('alice@example.com')
            _create_user('bob@example.com')
            lang, deck, cards = _setup_deck_with_cards(
                user_a.id, is_public=True, card_count=2,
            )
            deck_id = deck.id

        # Log in as Bob
        _login(client, 'bob@example.com')

        # Public decks page lists Alice's deck
        resp = client.get('/cards/public')
        assert resp.status_code == 200
        assert b'Basics' in resp.data
        assert b'alice@example.com' in resp.data or b'Spanish' in resp.data

    def test_public_deck_detail_accessible_by_other_user(self, client, app):
        """User B can view the detail page of user A's public deck."""
        with app.app_context():
            user_a = _create_user('alice@example.com')
            _create_user('bob@example.com')
            _lang, deck, cards = _setup_deck_with_cards(
                user_a.id, is_public=True, card_count=2,
            )
            deck_id = deck.id

        _login(client, 'bob@example.com')

        resp = client.get(f'/cards/decks/{deck_id}')
        assert resp.status_code == 200
        assert b'front 0' in resp.data
        assert b'back 0' in resp.data

    def test_public_deck_study_accessible_by_other_user(self, client, app):
        """User B can study user A's public deck."""
        with app.app_context():
            user_a = _create_user('alice@example.com')
            _create_user('bob@example.com')
            _lang, deck, cards = _setup_deck_with_cards(
                user_a.id, is_public=True, card_count=2,
            )
            deck_id = deck.id

        _login(client, 'bob@example.com')

        resp = client.get(f'/cards/decks/{deck_id}/study')
        assert resp.status_code == 200
        assert b'front 0' in resp.data
        assert b'back 0' in resp.data


# ------------------------------------------------------------------ #
#  3. Ownership Enforcement via HTTP
# ------------------------------------------------------------------ #

class TestOwnershipEnforcementHTTP:
    """User B gets 403 when accessing user A's private resources."""

    def test_private_deck_detail_returns_403(self, client, app):
        """User B cannot view user A's private deck detail."""
        with app.app_context():
            user_a = _create_user('alice@example.com')
            _create_user('bob@example.com')
            _lang, deck, _cards = _setup_deck_with_cards(
                user_a.id, is_public=False,
            )
            deck_id = deck.id

        _login(client, 'bob@example.com')

        resp = client.get(f'/cards/decks/{deck_id}')
        assert resp.status_code == 403

    def test_private_deck_study_returns_403(self, client, app):
        """User B cannot study user A's private deck."""
        with app.app_context():
            user_a = _create_user('alice@example.com')
            _create_user('bob@example.com')
            _lang, deck, _cards = _setup_deck_with_cards(
                user_a.id, is_public=False,
            )
            deck_id = deck.id

        _login(client, 'bob@example.com')

        resp = client.get(f'/cards/decks/{deck_id}/study')
        assert resp.status_code == 403

    def test_language_detail_returns_403_for_non_owner(self, client, app):
        """User B cannot view user A's language detail page."""
        with app.app_context():
            user_a = _create_user('alice@example.com')
            _create_user('bob@example.com')
            lang, _deck, _cards = _setup_deck_with_cards(user_a.id)
            language_id = lang.id

        _login(client, 'bob@example.com')

        resp = client.get(f'/cards/languages/{language_id}')
        assert resp.status_code == 403

    def test_delete_language_returns_403_for_non_owner(self, client, app):
        """User B cannot delete user A's language."""
        with app.app_context():
            user_a = _create_user('alice@example.com')
            _create_user('bob@example.com')
            lang, _deck, _cards = _setup_deck_with_cards(user_a.id)
            language_id = lang.id

        _login(client, 'bob@example.com')

        # Get a CSRF token from a page Bob can access
        resp = client.get('/cards/languages/create')
        csrf = _get_csrf_token(resp)

        resp = client.post(f'/cards/languages/{language_id}/delete', data={
            'csrf_token': csrf,
        })
        assert resp.status_code == 403

    def test_delete_deck_returns_403_for_non_owner(self, client, app):
        """User B cannot delete user A's deck."""
        with app.app_context():
            user_a = _create_user('alice@example.com')
            _create_user('bob@example.com')
            _lang, deck, _cards = _setup_deck_with_cards(user_a.id)
            deck_id = deck.id

        _login(client, 'bob@example.com')

        resp = client.get('/cards/languages/create')
        csrf = _get_csrf_token(resp)

        resp = client.post(f'/cards/decks/{deck_id}/delete', data={
            'csrf_token': csrf,
        })
        assert resp.status_code == 403

    def test_delete_card_returns_403_for_non_owner(self, client, app):
        """User B cannot delete user A's card."""
        with app.app_context():
            user_a = _create_user('alice@example.com')
            _create_user('bob@example.com')
            _lang, _deck, cards = _setup_deck_with_cards(user_a.id)
            card_id = cards[0].id

        _login(client, 'bob@example.com')

        resp = client.get('/cards/languages/create')
        csrf = _get_csrf_token(resp)

        resp = client.post(f'/cards/cards/{card_id}/delete', data={
            'csrf_token': csrf,
        })
        assert resp.status_code == 403

    def test_create_deck_under_others_language_returns_403(self, client, app):
        """User B cannot create a deck under user A's language."""
        with app.app_context():
            user_a = _create_user('alice@example.com')
            _create_user('bob@example.com')
            lang = CardService.create_language(user_a.id, 'Japanese')
            language_id = lang.id

        _login(client, 'bob@example.com')

        resp = client.get(f'/cards/languages/{language_id}/decks/create')
        assert resp.status_code == 403

    def test_create_card_in_others_deck_returns_403(self, client, app):
        """User B cannot create a card in user A's deck."""
        with app.app_context():
            user_a = _create_user('alice@example.com')
            _create_user('bob@example.com')
            _lang, deck, _cards = _setup_deck_with_cards(user_a.id)
            deck_id = deck.id

        _login(client, 'bob@example.com')

        resp = client.get(f'/cards/decks/{deck_id}/cards/create')
        assert resp.status_code == 403


# ------------------------------------------------------------------ #
#  4. Form Validation Errors
# ------------------------------------------------------------------ #

class TestFormValidationErrors:
    """Form validation errors render correctly in templates."""

    def test_create_language_empty_name_shows_error(self, client, app):
        """Submitting an empty language name re-renders the form with an error."""
        with app.app_context():
            _create_user()

        _login(client)

        resp = client.get('/cards/languages/create')
        csrf = _get_csrf_token(resp)

        resp = client.post('/cards/languages/create', data={
            'csrf_token': csrf,
            'name': '',
            'submit': 'Save',
        }, follow_redirects=True)
        assert resp.status_code == 200
        # Should show a validation error message
        assert b'required' in resp.data.lower() or b'error' in resp.data.lower() or b'This field is required' in resp.data

    def test_create_card_missing_fields_shows_errors(self, client, app):
        """Submitting a card form with missing fields re-renders with errors."""
        with app.app_context():
            user = _create_user()
            lang, deck, _ = _setup_deck_with_cards(user.id, card_count=0)
            deck_id = deck.id

        _login(client)

        resp = client.get(f'/cards/decks/{deck_id}/cards/create')
        csrf = _get_csrf_token(resp)

        resp = client.post(f'/cards/decks/{deck_id}/cards/create', data={
            'csrf_token': csrf,
            'front_text': '',
            'back_text': '',
            'submit': 'Save',
        }, follow_redirects=True)
        assert resp.status_code == 200
        # Should show validation errors for both fields
        assert b'required' in resp.data.lower() or b'Front text' in resp.data

    def test_create_deck_empty_name_shows_error(self, client, app):
        """Submitting a deck form with empty name re-renders with an error."""
        with app.app_context():
            user = _create_user()
            lang = CardService.create_language(user.id, 'German')
            language_id = lang.id

        _login(client)

        resp = client.get(f'/cards/languages/{language_id}/decks/create')
        csrf = _get_csrf_token(resp)

        resp = client.post(f'/cards/languages/{language_id}/decks/create', data={
            'csrf_token': csrf,
            'name': '',
            'description': '',
            'submit': 'Save',
        }, follow_redirects=True)
        assert resp.status_code == 200
        assert b'required' in resp.data.lower() or b'error' in resp.data.lower() or b'This field is required' in resp.data

    def test_duplicate_language_name_shows_error(self, client, app):
        """Creating a language with a duplicate name shows an error message."""
        with app.app_context():
            user = _create_user()
            CardService.create_language(user.id, 'Italian')

        _login(client)

        resp = client.get('/cards/languages/create')
        csrf = _get_csrf_token(resp)

        resp = client.post('/cards/languages/create', data={
            'csrf_token': csrf,
            'name': 'Italian',
            'submit': 'Save',
        }, follow_redirects=True)
        assert resp.status_code == 200
        assert b'already exists' in resp.data.lower()


# ------------------------------------------------------------------ #
#  5. Sidebar Navigation
# ------------------------------------------------------------------ #

class TestSidebarNavigation:
    """Sidebar navigation includes flash cards links for authenticated users."""

    def test_sidebar_contains_flash_cards_link(self, client, app):
        """The sidebar has a 'Flash Cards' link pointing to /cards/."""
        with app.app_context():
            _create_user()

        _login(client)

        resp = client.get('/cards/')
        assert resp.status_code == 200
        assert b'Flash Cards' in resp.data
        assert b'/cards/' in resp.data

    def test_sidebar_contains_public_decks_link(self, client, app):
        """The sidebar has a 'Public Decks' link pointing to /cards/public."""
        with app.app_context():
            _create_user()

        _login(client)

        resp = client.get('/cards/')
        assert resp.status_code == 200
        assert b'Public Decks' in resp.data
        assert b'/cards/public' in resp.data

    def test_sidebar_links_present_on_dashboard(self, client, app):
        """Flash Cards and Public Decks links appear on the main dashboard too."""
        with app.app_context():
            _create_user()

        _login(client)

        resp = client.get('/')
        assert resp.status_code == 200
        assert b'Flash Cards' in resp.data
        assert b'Public Decks' in resp.data
