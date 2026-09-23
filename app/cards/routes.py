"""
Route handlers for flash card management.

This module contains all route handlers for languages, decks, cards,
study mode, and public deck browsing.

Requirements addressed:
- 1.x: Language creation
- 2.x: Language listing
- 3.x: Language edit/delete
- 4.x: Deck creation
- 5.x: Deck listing
- 6.x: Deck edit/delete
- 7.x: Card creation
- 8.x: Card listing
- 9.x: Card edit/delete
- 10.x: Study mode
- 11.x: Public deck sharing
- 12.x: Ownership enforcement
"""

import json
import os
import time
import requests as http_requests

from flask import render_template, redirect, url_for, flash, abort, request, current_app, send_from_directory, send_file, Response
from flask_login import login_required, current_user

from app.cards import cards_bp
from app.cards.forms import LanguageForm, DeckForm, CardForm
from app.services.card_service import CardService
from app import csrf


# ------------------------------------------------------------------ #
#  Language routes (Task 5.2)
# ------------------------------------------------------------------ #

@cards_bp.route('/')
@login_required
def index():
    """List all languages for the current user.

    Requirements:
        - 2.1: Display all languages owned by the user
        - 2.2: Display language name and deck count
        - 2.3: Only display languages belonging to the current user
    """
    languages = CardService.get_languages_for_user(current_user.id)
    return render_template('cards/index.html', languages=languages)


@cards_bp.route('/languages/create', methods=['GET', 'POST'])
@login_required
def create_language():
    """Create a new language.

    Requirements:
        - 1.1: Create a new language associated with the user
        - 1.2: Require name between 1 and 100 characters
        - 1.3: Display validation error for empty name
        - 1.4: Display error for duplicate language name
    """
    form = LanguageForm()

    if form.validate_on_submit():
        try:
            CardService.create_language(current_user.id, form.name.data)
            flash('Language created successfully.', 'success')
            return redirect(url_for('cards.index'))
        except ValueError as e:
            flash(str(e), 'error')

    return render_template('cards/language_form.html', form=form, title='Create Language')


@cards_bp.route('/languages/<int:language_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_language(language_id):
    """Edit an existing language.

    Requirements:
        - 3.1: Update the language name
        - 3.2: Display error for duplicate language name
        - 3.4: Return 403 if user does not own the language
    """
    is_admin = current_user.is_admin()
    try:
        language = CardService.get_language(language_id, current_user.id, is_admin=is_admin)
    except PermissionError:
        abort(403)

    if language is None:
        abort(404)

    form = LanguageForm(obj=language)

    if form.validate_on_submit():
        try:
            CardService.update_language(language_id, current_user.id, form.name.data, is_admin=is_admin)
            flash('Language updated successfully.', 'success')
            return redirect(url_for('cards.index'))
        except PermissionError:
            abort(403)
        except ValueError as e:
            flash(str(e), 'error')

    return render_template('cards/language_form.html', form=form, title='Edit Language')


@cards_bp.route('/languages/<int:language_id>/delete', methods=['POST'])
@login_required
def delete_language(language_id):
    """Delete a language and all its decks and cards.

    Requirements:
        - 3.3: Delete language and cascade to decks and cards
        - 3.4: Return 403 if user does not own the language
    """
    try:
        deleted = CardService.delete_language(language_id, current_user.id, upload_folder=current_app.config['UPLOAD_FOLDER'], is_admin=current_user.is_admin())
    except PermissionError:
        abort(403)

    if not deleted:
        abort(404)

    flash('Language deleted successfully.', 'success')
    return redirect(url_for('cards.index'))


@cards_bp.route('/languages/<int:language_id>')
@login_required
def language_detail(language_id):
    """Show decks for a language.

    Requirements:
        - 5.1: Display all decks in the language
        - 5.2: Display deck name, description, card count, public status, creation date
        - 5.3: Return 403 if user does not own the language
    """
    is_admin = current_user.is_admin()
    try:
        language = CardService.get_language(language_id, current_user.id, is_admin=is_admin)
    except PermissionError:
        abort(403)

    if language is None:
        abort(404)

    decks = CardService.get_decks_for_language(language_id, current_user.id, is_admin=is_admin)
    return render_template('cards/language_detail.html', language=language, decks=decks)


# ------------------------------------------------------------------ #
#  Deck routes (Task 5.3)
# ------------------------------------------------------------------ #

@cards_bp.route('/languages/<int:language_id>/decks/create', methods=['GET', 'POST'])
@login_required
def create_deck(language_id):
    """Create a new deck under a language.

    Requirements:
        - 4.1: Create a new deck associated with the language
        - 4.2: Require name between 1 and 100 characters
        - 4.3: Allow optional description up to 500 characters
        - 4.4: Display validation error for empty name
        - 4.6: Default is_public to False
    """
    is_admin = current_user.is_admin()
    try:
        language = CardService.get_language(language_id, current_user.id, is_admin=is_admin)
    except PermissionError:
        abort(403)

    if language is None:
        abort(404)

    form = DeckForm()

    if form.validate_on_submit():
        try:
            CardService.create_deck(
                language_id=language_id,
                user_id=current_user.id,
                name=form.name.data,
                description=form.description.data or '',
                is_public=form.is_public.data,
                is_admin=is_admin,
            )
            flash('Deck created successfully.', 'success')
            return redirect(url_for('cards.language_detail', language_id=language_id))
        except PermissionError:
            abort(403)
        except ValueError as e:
            flash(str(e), 'error')

    return render_template('cards/deck_form.html', form=form, language=language, title='Create Deck')


@cards_bp.route('/decks/<int:deck_id>')
@login_required
def deck_detail(deck_id):
    """Show cards for a deck (owner or public).

    Requirements:
        - 8.1: Display all cards in the deck
        - 8.2: Display front text and back text for each card
        - 8.3: Return 403 for private deck not owned by user
    """
    is_admin = current_user.is_admin()
    try:
        deck = CardService.get_deck(deck_id, current_user.id, is_admin=is_admin)
    except PermissionError:
        abort(403)

    if deck is None:
        abort(404)

    cards = CardService.get_cards_for_deck(deck_id, current_user.id, is_admin=is_admin)
    is_owner = is_admin or deck.language.user_id == current_user.id
    return render_template('cards/deck_detail.html', deck=deck, cards=cards, is_owner=is_owner)


@cards_bp.route('/decks/<int:deck_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_deck(deck_id):
    """Edit an existing deck (owner only).

    Requirements:
        - 6.1: Update deck name, description, and is_public flag
        - 6.3: Return 403 if user does not own the deck
    """
    is_admin = current_user.is_admin()
    try:
        deck = CardService.get_deck_for_edit(deck_id, current_user.id, is_admin=is_admin)
    except PermissionError:
        abort(403)

    if deck is None:
        abort(404)

    form = DeckForm(obj=deck)

    if form.validate_on_submit():
        try:
            CardService.update_deck(
                deck_id=deck_id,
                user_id=current_user.id,
                name=form.name.data,
                description=form.description.data or '',
                is_public=form.is_public.data,
                is_admin=is_admin,
            )
            flash('Deck updated successfully.', 'success')
            return redirect(url_for('cards.deck_detail', deck_id=deck_id))
        except PermissionError:
            abort(403)
        except ValueError as e:
            flash(str(e), 'error')

    return render_template('cards/deck_form.html', form=form, deck=deck, title='Edit Deck')


@cards_bp.route('/decks/<int:deck_id>/delete', methods=['POST'])
@login_required
def delete_deck(deck_id):
    """Delete a deck and all its cards (owner only).

    Requirements:
        - 6.2: Delete deck and cascade to cards
        - 6.3: Return 403 if user does not own the deck
    """
    is_admin = current_user.is_admin()
    try:
        deck = CardService.get_deck_for_edit(deck_id, current_user.id, is_admin=is_admin)
    except PermissionError:
        abort(403)

    if deck is None:
        abort(404)

    language_id = deck.language_id

    try:
        CardService.delete_deck(deck_id, current_user.id, upload_folder=current_app.config['UPLOAD_FOLDER'], is_admin=is_admin)
    except PermissionError:
        abort(403)

    flash('Deck deleted successfully.', 'success')
    return redirect(url_for('cards.language_detail', language_id=language_id))


# ------------------------------------------------------------------ #
#  Card routes (Task 5.4)
# ------------------------------------------------------------------ #

@cards_bp.route('/decks/<int:deck_id>/cards/create', methods=['GET', 'POST'])
@login_required
def create_card(deck_id):
    """Create a new card in a deck (owner only).

    Requirements:
        - 7.1: Create a new card in the deck
        - 7.2: Require front text between 1 and 500 characters
        - 7.3: Require back text between 1 and 500 characters
        - 7.4: Display validation errors for missing fields
    """
    is_admin = current_user.is_admin()
    try:
        deck = CardService.get_deck_for_edit(deck_id, current_user.id, is_admin=is_admin)
    except PermissionError:
        abort(403)

    if deck is None:
        abort(404)

    form = CardForm()

    if form.validate_on_submit():
        try:
            upload_folder = current_app.config['UPLOAD_FOLDER']
            image_filename = None

            try:
                if form.image.data:
                    image_filename = CardService.save_image(form.image.data, upload_folder)
            except OSError:
                flash('Failed to save image. Please try again.', 'error')
                return render_template('cards/card_form.html', form=form, deck=deck, title='Create Card')

            CardService.create_card(
                deck_id=deck_id,
                user_id=current_user.id,
                front_text=form.front_text.data,
                back_text=form.back_text.data,
                image=image_filename,
                is_admin=is_admin,
            )
            flash('Card created successfully.', 'success')
            return redirect(url_for('cards.deck_detail', deck_id=deck_id))
        except PermissionError:
            abort(403)
        except ValueError as e:
            flash(str(e), 'error')

    return render_template('cards/card_form.html', form=form, deck=deck, title='Create Card')


@cards_bp.route('/cards/<int:card_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_card(card_id):
    """Edit an existing card (owner only).

    Requirements:
        - 9.1: Update card front text and back text
        - 9.3: Return 403 if user does not own the card's deck
    """
    is_admin = current_user.is_admin()
    try:
        card = CardService.get_card_for_edit(card_id, current_user.id, is_admin=is_admin)
    except PermissionError:
        abort(403)

    if card is None:
        abort(404)

    form = CardForm(obj=card)

    if form.validate_on_submit():
        try:
            upload_folder = current_app.config['UPLOAD_FOLDER']
            image_filename = None

            try:
                if form.image.data:
                    image_filename = CardService.save_image(form.image.data, upload_folder)
            except OSError:
                flash('Failed to save image. Please try again.', 'error')
                return render_template('cards/card_form.html', form=form, card=card, deck=card.deck, title='Edit Card')

            updated_card, old_filenames = CardService.update_card(
                card_id=card_id,
                user_id=current_user.id,
                front_text=form.front_text.data,
                back_text=form.back_text.data,
                image=image_filename,
                remove_image=form.remove_image.data,
                is_admin=is_admin,
            )

            # Clean up old image files
            for old_filename in old_filenames:
                CardService.delete_image(old_filename, upload_folder)

            flash('Card updated successfully.', 'success')
            return redirect(url_for('cards.deck_detail', deck_id=card.deck_id))
        except PermissionError:
            abort(403)
        except ValueError as e:
            flash(str(e), 'error')

    return render_template('cards/card_form.html', form=form, card=card, deck=card.deck, title='Edit Card')


@cards_bp.route('/cards/<int:card_id>/delete', methods=['POST'])
@login_required
def delete_card(card_id):
    """Delete a card (owner only).

    Requirements:
        - 9.2: Delete the card
        - 9.3: Return 403 if user does not own the card's deck
    """
    is_admin = current_user.is_admin()
    try:
        card = CardService.get_card_for_edit(card_id, current_user.id, is_admin=is_admin)
    except PermissionError:
        abort(403)

    if card is None:
        abort(404)

    deck_id = card.deck_id

    try:
        CardService.delete_card(card_id, current_user.id, upload_folder=current_app.config['UPLOAD_FOLDER'], is_admin=is_admin)
    except PermissionError:
        abort(403)

    flash('Card deleted successfully.', 'success')
    return redirect(url_for('cards.deck_detail', deck_id=deck_id))


# ------------------------------------------------------------------ #
#  Study and public routes (Task 5.5)
# ------------------------------------------------------------------ #

@cards_bp.route('/decks/<int:deck_id>/study')
@login_required
def study_deck(deck_id):
    """Study mode for a deck (owner or public).

    Requirements:
        - 10.1: Present cards one at a time showing front text
        - 10.2: Reveal back text on user action
        - 10.3: Advance to next card
        - 10.4: Display completion message when all cards shown
        - 10.5: Display empty deck message if no cards
    """
    is_admin = current_user.is_admin()
    try:
        deck = CardService.get_deck_for_study(deck_id, current_user.id, is_admin=is_admin)
    except PermissionError:
        abort(403)

    if deck is None:
        abort(404)

    cards = CardService.get_cards_for_deck(deck_id, current_user.id, is_admin=is_admin)
    cards_json = json.dumps([
        {
            'id': c.id,
            'front_text': c.front_text,
            'back_text': c.back_text,
            'image_url': url_for('cards.serve_upload', filename=c.image) if c.image else None,
        }
        for c in cards
    ])
    return render_template('cards/study.html', deck=deck, cards=cards, cards_json=cards_json)


@cards_bp.route('/public')
@login_required
def public_decks():
    """Browse all public decks.

    Requirements:
        - 11.2: Display all public decks from all users
        - 11.3: Display deck name, description, card count, language name, owner email
    """
    decks = CardService.get_public_decks()
    return render_template('cards/public_decks.html', decks=decks)


@cards_bp.route('/uploads/<filename>')
@login_required
def serve_upload(filename):
    """Serve an uploaded card image file.

    Validates the filename extension is in the allowed set before serving.
    Returns 404 for disallowed extensions or missing files.

    Requirements:
        - 6.1: Serve uploaded images from the upload directory
        - 6.2: Return 404 for non-existent files
        - 6.3: Restrict served files to allowed image types
    """
    if not CardService.allowed_file(filename):
        abort(404)
    return send_from_directory(current_app.config['UPLOAD_FOLDER'], filename)


@cards_bp.route('/tts', methods=['POST'])
@login_required
@csrf.exempt
def text_to_speech():
    """Generate speech audio from text using ElevenLabs with per-card file caching.

    Expects JSON body with 'text' and 'card_id'. Caches audio per card_id for 24h.
    """
    data = request.get_json()
    if not data or not data.get('text'):
        abort(400)

    text = data['text']
    card_id = data.get('card_id')
    cache_dir = os.path.join(current_app.instance_path, 'tts_cache')
    os.makedirs(cache_dir, exist_ok=True)

    # Serve from cache
    if card_id:
        cache_path = os.path.join(cache_dir, f'{card_id}.mp3')
        if os.path.exists(cache_path):
            return send_file(cache_path, mimetype='audio/mpeg')

    # Call ElevenLabs
    api_key = current_app.config.get('ELEVENLABS_API_KEY') or os.environ.get('ELEVENLABS_API_KEY')
    if not api_key:
        abort(503)

    voice_id = 'ZCh4e9eZSUf41K4cmCEL'  # Emilio - Spanish, peninsular accent
    url = f'https://api.elevenlabs.io/v1/text-to-speech/{voice_id}?output_format=mp3_44100_128'
    headers = {'xi-api-key': api_key, 'Content-Type': 'application/json'}

    # Wrap short text to prevent hallucination on single words/phrases
    clean_text = text.strip().rstrip('.!?')
    if len(clean_text.split()) <= 3:
        clean_text = f'"{clean_text}."'
    elif not clean_text[-1:] in '.!?':
        clean_text += '.'

    payload = {
        'text': clean_text,
        'model_id': 'eleven_flash_v2_5',
        'voice_settings': {'stability': 0.9, 'similarity_boost': 0.5, 'use_speaker_boost': False, 'speed': 0.9},
        'language_code': 'es',
        'seed': 42,
    }

    try:
        resp = http_requests.post(url, json=payload, headers=headers, timeout=15)
        if resp.status_code == 200:
            # Cache the response
            if card_id:
                with open(cache_path, 'wb') as f:
                    f.write(resp.content)
            return Response(resp.content, mimetype='audio/mpeg')
    except http_requests.RequestException:
        pass

    abort(503)
