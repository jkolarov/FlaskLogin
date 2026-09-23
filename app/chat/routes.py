import json
from datetime import datetime, timedelta

from flask import render_template, redirect, url_for, request, jsonify, abort, flash, Response, stream_with_context
from flask_login import login_required, current_user

from app.chat import chat_bp
from app.models import db, Conversation, Message, ChatSettings, Card, Deck, Language, User
from app.services.chat_service import ChatService
from app.chat.prompts import build_system_prompt


# ------------------------------------------------------------------ #
#  Helpers
# ------------------------------------------------------------------ #

def _get_vocabulary(deck_id: int) -> list[dict]:
    """Load up to 100 card pairs from a deck."""
    cards = Card.query.filter_by(deck_id=deck_id).limit(100).all()
    return [{'front': c.front_text, 'back': c.back_text} for c in cards]


def _build_messages(conv: Conversation, settings: ChatSettings, new_user_msg: str | None = None) -> list[dict]:
    """Build the messages list for the LLM: system prompt + truncated history + optional new message."""
    vocabulary = _get_vocabulary(conv.deck_id) if conv.deck_id else None
    system_prompt = build_system_prompt(settings, conv.mode, conv.cefr_level, vocabulary, conv.scenario_hint)

    messages = [{'role': 'system', 'content': system_prompt}]

    # Truncate history to last N messages (excluding system)
    history = [m for m in conv.messages if m.role != 'system']
    history = history[-settings.max_history_messages:]
    for m in history:
        messages.append({'role': m.role, 'content': m.content})

    if new_user_msg:
        messages.append({'role': 'user', 'content': new_user_msg})

    return messages


def _cleanup_old_conversations(user_id: int):
    """Delete conversations older than retention_days."""
    settings = ChatSettings.get_or_create()
    cutoff = datetime.utcnow() - timedelta(days=settings.retention_days)
    old = Conversation.query.filter(
        Conversation.user_id == user_id,
        Conversation.created_at < cutoff,
    ).all()
    for conv in old:
        db.session.delete(conv)
    if old:
        db.session.commit()


# ------------------------------------------------------------------ #
#  Views
# ------------------------------------------------------------------ #

@chat_bp.route('/')
@login_required
def index():
    """List conversations or show empty state."""
    _cleanup_old_conversations(current_user.id)
    conversations = (
        Conversation.query
        .filter_by(user_id=current_user.id)
        .order_by(Conversation.updated_at.desc())
        .all()
    )
    return render_template('chat/index.html', conversations=conversations, active_conversation=None)


@chat_bp.route('/<int:conversation_id>')
@login_required
def conversation(conversation_id):
    """View a specific conversation."""
    conv = Conversation.query.filter_by(id=conversation_id, user_id=current_user.id).first_or_404()
    conversations = (
        Conversation.query
        .filter_by(user_id=current_user.id)
        .order_by(Conversation.updated_at.desc())
        .all()
    )
    return render_template('chat/index.html', conversations=conversations, active_conversation=conv)


# ------------------------------------------------------------------ #
#  Conversation CRUD
# ------------------------------------------------------------------ #

@chat_bp.route('/new', methods=['POST'])
@login_required
def new_conversation():
    """Create a new conversation and redirect to it."""
    mode = request.form.get('mode', 'free')
    if mode not in ('free', 'scenario', 'deck'):
        mode = 'free'

    cefr_level = request.form.get('cefr_level', current_user.cefr_level or 'A2')
    deck_id = request.form.get('deck_id', type=int) or None
    scenario_hint = request.form.get('scenario_hint', '').strip() or None

    conv = Conversation(
        user_id=current_user.id,
        mode=mode,
        cefr_level=cefr_level,
        deck_id=deck_id,
        scenario_hint=scenario_hint,
    )
    db.session.add(conv)
    db.session.commit()

    # For scenario mode, generate the opening scene automatically
    if mode == 'scenario':
        settings = ChatService.get_settings()
        messages = _build_messages(conv, settings, new_user_msg='Start the scenario.')
        reply = ChatService.send_message(messages)
        # Save the trigger and reply
        db.session.add(Message(conversation_id=conv.id, role='user', content='Start the scenario.'))
        db.session.add(Message(conversation_id=conv.id, role='assistant', content=reply))
        conv.title = (scenario_hint or 'Scenario')[:50]
        db.session.commit()

    return redirect(url_for('chat.conversation', conversation_id=conv.id))


@chat_bp.route('/<int:conversation_id>/delete', methods=['POST'])
@login_required
def delete_conversation(conversation_id):
    """Delete a conversation."""
    conv = Conversation.query.filter_by(id=conversation_id, user_id=current_user.id).first_or_404()
    db.session.delete(conv)
    db.session.commit()
    flash('Conversation deleted.', 'success')
    return redirect(url_for('chat.index'))


# ------------------------------------------------------------------ #
#  Streaming endpoint
# ------------------------------------------------------------------ #

@chat_bp.route('/<int:conversation_id>/stream', methods=['POST'])
@login_required
def stream(conversation_id):
    """SSE endpoint: saves user message, streams assistant reply, saves it after."""
    conv = Conversation.query.filter_by(id=conversation_id, user_id=current_user.id).first_or_404()
    data = request.get_json(silent=True) or {}
    user_text = (data.get('message') or '').strip()
    if not user_text:
        return jsonify(error='Empty message'), 400

    # Save user message
    db.session.add(Message(conversation_id=conv.id, role='user', content=user_text))
    if not conv.title:
        conv.title = user_text[:50]
    conv.updated_at = datetime.utcnow()
    db.session.commit()

    settings = ChatService.get_settings()
    llm_messages = _build_messages(conv, settings)

    def generate():
        full_text = ''
        for token in ChatService.stream_message(llm_messages):
            full_text += token
            yield f'data: {json.dumps({"token": token})}\n\n'

        # Save assistant message after stream completes
        db.session.add(Message(conversation_id=conv.id, role='assistant', content=full_text))
        conv.updated_at = datetime.utcnow()
        db.session.commit()

        # Check for placement test result
        if conv.mode == 'placement' and '[RESULT]' in full_text:
            _handle_placement_result(full_text)

        yield f'data: {json.dumps({"done": True})}\n\n'

    return Response(stream_with_context(generate()), content_type='text/event-stream')


# ------------------------------------------------------------------ #
#  Placement test
# ------------------------------------------------------------------ #

@chat_bp.route('/placement-test', methods=['POST'])
@login_required
def placement_test():
    """Create a placement test conversation."""
    conv = Conversation(
        user_id=current_user.id,
        mode='placement',
        cefr_level='A2',  # starting level doesn't matter for placement
        title='Placement Test',
    )
    db.session.add(conv)
    db.session.commit()

    # Generate the first assessment question
    settings = ChatService.get_settings()
    messages = _build_messages(conv, settings, new_user_msg='Hola, estoy listo para la evaluación.')
    reply = ChatService.send_message(messages)
    db.session.add(Message(conversation_id=conv.id, role='user', content='Hola, estoy listo para la evaluación.'))
    db.session.add(Message(conversation_id=conv.id, role='assistant', content=reply))
    db.session.commit()

    return redirect(url_for('chat.conversation', conversation_id=conv.id))


def _handle_placement_result(text: str):
    """Parse [RESULT]...[/RESULT] and update user's CEFR level."""
    import re
    match = re.search(r'\[RESULT\](.*?)\[/RESULT\]', text, re.DOTALL)
    if not match:
        return
    try:
        result = json.loads(match.group(1))
        level = result.get('level', '').upper().strip()
        if level in ('A1', 'A2', 'B1', 'B2', 'C1', 'C2'):
            current_user.cefr_level = level
            db.session.commit()
    except (json.JSONDecodeError, AttributeError):
        pass


# ------------------------------------------------------------------ #
#  API endpoints
# ------------------------------------------------------------------ #

@chat_bp.route('/api/decks')
@login_required
def api_decks():
    """Return the current user's decks as JSON for the conversation form."""
    decks = (
        db.session.query(Deck.id, Deck.name, Language.name.label('language'))
        .join(Language, Deck.language_id == Language.id)
        .filter(Language.user_id == current_user.id)
        .order_by(Language.name, Deck.name)
        .all()
    )
    return jsonify([{'id': d.id, 'name': d.name, 'language': d.language} for d in decks])
