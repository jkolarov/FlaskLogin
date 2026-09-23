"""
Admin routes for the Flask Auth Skeleton application.

This module provides routes for:
- Viewing all users
- Editing user roles
- Deleting users

Requirements addressed:
- 6.1: Admin_Panel SHALL display a list of all users with their roles
- 6.2: Admin changes a user's role
- 6.3: Admin deletes a user
- 6.4: Prevent admin self-deletion
- 6.5: Display email, role, and registration date for each user
- 10.4: THE System SHALL sanitize all user inputs to prevent injection attacks
"""

from flask import render_template, redirect, url_for, flash, abort, current_app
from flask_login import login_required, current_user

from app.admin import admin_bp
from app.admin.forms import EditUserRoleForm
from app.auth.decorators import admin_required
from app.services.user_service import UserService
from app.services.card_service import CardService
from app.cards.forms import LanguageForm, DeckForm, CardForm
from app.utils.sanitization import sanitize_role
from app.models import ChatSettings, db


@admin_bp.route('/users')
@login_required
@admin_required
def list_users():
    """
    Display list of all users with their email, role, and registration date.
    
    This route retrieves all users from the database using UserService
    and displays them in a table format with edit and delete action buttons.
    
    Requirements:
        - 6.1: Display a list of all users with their roles
        - 6.5: Display email, role, and registration date for each user
    
    Returns:
        Rendered admin/users.html template with list of all users.
    """
    users = UserService.get_all_users()
    return render_template('admin/users.html', users=users)


@admin_bp.route('/users/<int:user_id>/edit', methods=['GET', 'POST'])
@login_required
@admin_required
def edit_user(user_id: int):
    """
    Edit user role.
    
    This route allows admins to change a user's role between 'admin' and 'user'.
    On GET, it displays a form with the current role selected.
    On POST, it validates and sanitizes the input, then updates the role.
    
    Args:
        user_id: ID of the user to edit
    
    Requirements:
        - 6.2: WHEN an Admin changes a user's role, THE User_Repository SHALL 
               update the role and persist the change
        - 10.4: THE System SHALL sanitize all user inputs to prevent injection attacks
    
    Returns:
        GET: Rendered edit_user.html template with user data
        POST: Redirect to user list with success/error flash message
    
    Raises:
        404: If user with given ID is not found
    """
    # Get the user or return 404 if not found
    user = UserService.get_user_by_id(user_id)
    if user is None:
        abort(404)
    
    # Create form and set current role as default
    form = EditUserRoleForm()
    
    if form.validate_on_submit():
        # Get and sanitize the new role from the form (Requirement 10.4)
        new_role = sanitize_role(form.role.data)
        
        # Validate the sanitized role
        if new_role is None:
            flash('Invalid role selected. Please choose either Admin or User.', 'error')
            return render_template('admin/edit_user.html', user=user, form=form)
        
        # Update the user's role
        try:
            success = UserService.update_user_role(user_id, new_role)
            if success:
                flash(f'Successfully updated role for {user.email} to {new_role}.', 'success')
            else:
                flash('Failed to update user role. Please try again.', 'error')
        except ValueError as e:
            flash(str(e), 'error')
            return render_template('admin/edit_user.html', user=user, form=form)
        
        return redirect(url_for('admin.list_users'))
    
    # For GET request, pre-select the current role
    if not form.is_submitted():
        form.role.data = user.role
    
    # GET request or validation failed - display the edit form
    return render_template('admin/edit_user.html', user=user, form=form)


@admin_bp.route('/users/<int:user_id>/delete', methods=['POST'])
@login_required
@admin_required
def delete_user(user_id: int):
    """
    Delete a user from the database.
    
    This route allows admins to delete users from the system. It prevents
    admins from deleting their own account to ensure there's always at least
    one admin who can manage the system.
    
    Args:
        user_id: ID of the user to delete
    
    Requirements:
        - 6.3: WHEN an Admin deletes a user, THE User_Repository SHALL remove 
               the user from the database
        - 6.4: WHEN an Admin attempts to delete their own account, THE System 
               SHALL prevent the deletion and display an error
    
    Returns:
        Redirect to user list with success/error flash message
    
    Raises:
        404: If user with given ID is not found
    """
    # Prevent self-deletion (Requirement 6.4)
    if user_id == current_user.id:
        flash('You cannot delete your own account.', 'error')
        return redirect(url_for('admin.list_users'))
    
    # Get the user or return 404 if not found
    user = UserService.get_user_by_id(user_id)
    if user is None:
        abort(404)
    
    # Store email for the success message before deletion
    user_email = user.email
    
    # Delete the user (Requirement 6.3)
    success = UserService.delete_user(user_id)
    
    if success:
        flash(f'Successfully deleted user {user_email}.', 'success')
    else:
        flash('Failed to delete user. Please try again.', 'error')
    
    return redirect(url_for('admin.list_users'))


# ------------------------------------------------------------------ #
#  Content management routes
# ------------------------------------------------------------------ #

@admin_bp.route('/languages')
@login_required
@admin_required
def list_languages():
    """List all languages across all users."""
    languages = CardService.get_all_languages()
    return render_template('admin/languages.html', languages=languages)


@admin_bp.route('/languages/<int:language_id>')
@login_required
@admin_required
def language_detail(language_id):
    """View decks in a language (admin)."""
    language = CardService.get_language(language_id, current_user.id, is_admin=True)
    if language is None:
        abort(404)
    decks = CardService.get_decks_for_language(language_id, current_user.id, is_admin=True)
    return render_template('admin/language_detail.html', language=language, decks=decks)


@admin_bp.route('/languages/<int:language_id>/edit', methods=['GET', 'POST'])
@login_required
@admin_required
def edit_language(language_id):
    """Edit a language (admin)."""
    language = CardService.get_language(language_id, current_user.id, is_admin=True)
    if language is None:
        abort(404)
    form = LanguageForm(obj=language)
    if form.validate_on_submit():
        try:
            CardService.update_language(language_id, current_user.id, form.name.data, is_admin=True)
            flash('Language updated successfully.', 'success')
            return redirect(url_for('admin.language_detail', language_id=language_id))
        except ValueError as e:
            flash(str(e), 'error')
    return render_template('admin/edit_language.html', form=form, language=language)


@admin_bp.route('/languages/<int:language_id>/delete', methods=['POST'])
@login_required
@admin_required
def delete_language(language_id):
    """Delete a language (admin)."""
    deleted = CardService.delete_language(
        language_id, current_user.id,
        upload_folder=current_app.config['UPLOAD_FOLDER'], is_admin=True
    )
    if not deleted:
        abort(404)
    flash('Language deleted successfully.', 'success')
    return redirect(url_for('admin.list_languages'))


@admin_bp.route('/decks/<int:deck_id>')
@login_required
@admin_required
def deck_detail(deck_id):
    """View cards in a deck (admin)."""
    deck = CardService.get_deck(deck_id, current_user.id, is_admin=True)
    if deck is None:
        abort(404)
    cards = CardService.get_cards_for_deck(deck_id, current_user.id, is_admin=True)
    return render_template('admin/deck_detail.html', deck=deck, cards=cards)


@admin_bp.route('/decks/<int:deck_id>/edit', methods=['GET', 'POST'])
@login_required
@admin_required
def edit_deck(deck_id):
    """Edit a deck (admin)."""
    deck = CardService.get_deck_for_edit(deck_id, current_user.id, is_admin=True)
    if deck is None:
        abort(404)
    form = DeckForm(obj=deck)
    if form.validate_on_submit():
        try:
            CardService.update_deck(
                deck_id=deck_id, user_id=current_user.id,
                name=form.name.data, description=form.description.data or '',
                is_public=form.is_public.data, is_admin=True,
            )
            flash('Deck updated successfully.', 'success')
            return redirect(url_for('admin.deck_detail', deck_id=deck_id))
        except ValueError as e:
            flash(str(e), 'error')
    return render_template('admin/edit_deck.html', form=form, deck=deck)


@admin_bp.route('/decks/<int:deck_id>/delete', methods=['POST'])
@login_required
@admin_required
def delete_deck(deck_id):
    """Delete a deck (admin)."""
    deck = CardService.get_deck_for_edit(deck_id, current_user.id, is_admin=True)
    if deck is None:
        abort(404)
    language_id = deck.language_id
    CardService.delete_deck(deck_id, current_user.id, upload_folder=current_app.config['UPLOAD_FOLDER'], is_admin=True)
    flash('Deck deleted successfully.', 'success')
    return redirect(url_for('admin.language_detail', language_id=language_id))


@admin_bp.route('/cards/<int:card_id>/edit', methods=['GET', 'POST'])
@login_required
@admin_required
def edit_card(card_id):
    """Edit a card (admin)."""
    card = CardService.get_card_for_edit(card_id, current_user.id, is_admin=True)
    if card is None:
        abort(404)
    form = CardForm(obj=card)
    if form.validate_on_submit():
        try:
            upload_folder = current_app.config['UPLOAD_FOLDER']
            image_filename = None
            if form.image.data:
                image_filename = CardService.save_image(form.image.data, upload_folder)
            updated_card, old_filenames = CardService.update_card(
                card_id=card_id, user_id=current_user.id,
                front_text=form.front_text.data, back_text=form.back_text.data,
                image=image_filename, remove_image=form.remove_image.data,
                is_admin=True,
            )
            for old_filename in old_filenames:
                CardService.delete_image(old_filename, upload_folder)
            flash('Card updated successfully.', 'success')
            return redirect(url_for('admin.deck_detail', deck_id=card.deck_id))
        except ValueError as e:
            flash(str(e), 'error')
    return render_template('admin/edit_card.html', form=form, card=card)


@admin_bp.route('/cards/<int:card_id>/delete', methods=['POST'])
@login_required
@admin_required
def delete_card(card_id):
    """Delete a card (admin)."""
    card = CardService.get_card_for_edit(card_id, current_user.id, is_admin=True)
    if card is None:
        abort(404)
    deck_id = card.deck_id
    CardService.delete_card(card_id, current_user.id, upload_folder=current_app.config['UPLOAD_FOLDER'], is_admin=True)
    flash('Card deleted successfully.', 'success')
    return redirect(url_for('admin.deck_detail', deck_id=deck_id))


@admin_bp.route('/chat-settings', methods=['GET', 'POST'])
@login_required
@admin_required
def chat_settings():
    """View and edit AI chat configuration."""
    from flask import request as req
    settings = ChatSettings.get_or_create()

    if req.method == 'POST':
        settings.ollama_url = req.form.get('ollama_url', '').strip()
        settings.model_name = req.form.get('model_name', '').strip()
        settings.temperature = max(0.0, min(2.0, float(req.form.get('temperature', 1.0))))
        settings.top_p = max(0.0, min(1.0, float(req.form.get('top_p', 0.95))))
        settings.top_k = max(1, min(200, int(req.form.get('top_k', 64))))
        settings.max_context_length = max(512, int(req.form.get('max_context_length', 8192)))
        settings.thinking_enabled = req.form.get('thinking_enabled') == '1'
        settings.max_history_messages = max(2, min(100, int(req.form.get('max_history_messages', 20))))
        settings.retention_days = max(1, min(365, int(req.form.get('retention_days', 30))))

        prompts = {}
        for level in ['A1', 'A2', 'B1', 'B2', 'C1', 'C2']:
            prompts[level] = req.form.get(f'cefr_{level}', '').strip()
        settings.set_cefr_prompts(prompts)

        db.session.commit()
        flash('Chat settings saved.', 'success')
        return redirect(url_for('admin.chat_settings'))

    return render_template(
        'admin/chat_settings.html',
        settings=settings,
        cefr_prompts=settings.get_cefr_prompts(),
    )
