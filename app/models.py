"""
Database models for the Flask Auth Skeleton application.

This module defines SQLAlchemy models for user authentication and OAuth integration.

Requirements addressed:
- 9.1: User_Repository SHALL store user records with: id, email, password_hash, role, created_at
- 9.2: User_Repository SHALL store OAuth links with: id, user_id, provider, provider_user_id
"""

import json
from datetime import datetime
from typing import Optional

from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy import String, Integer, Float, Text, DateTime, Boolean, ForeignKey, UniqueConstraint

# Initialize SQLAlchemy instance
# This will be bound to the Flask app in the application factory
db = SQLAlchemy()


class User(db.Model, UserMixin):
    """
    User account model.
    
    Implements Flask-Login's UserMixin for session management compatibility.
    Supports both email/password and OAuth authentication methods.
    
    Attributes:
        id: Primary key identifier
        email: Unique email address for the user
        password_hash: Bcrypt hashed password (nullable for OAuth-only users)
        role: User role ('user' or 'admin')
        created_at: Timestamp of account creation
        oauth_accounts: Related OAuth provider accounts
    
    Requirements:
        - 9.1: Store user records with id, email, password_hash, role, created_at
    """
    
    __tablename__ = 'users'
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)  # Nullable for OAuth-only users
    role: Mapped[str] = mapped_column(String(50), nullable=False, default='user')
    cefr_level: Mapped[Optional[str]] = mapped_column(String(5), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    
    # Relationship to OAuth accounts
    oauth_accounts: Mapped[list['OAuthAccount']] = relationship(
        'OAuthAccount',
        back_populates='user',
        lazy='dynamic',
        cascade='all, delete-orphan'
    )
    
    def is_admin(self) -> bool:
        """
        Check if user has admin role.
        
        Returns:
            True if user has 'admin' role, False otherwise.
        """
        return self.role == 'admin'
    
    def __repr__(self) -> str:
        """Return string representation of User."""
        return f'<User {self.email}>'


class OAuthAccount(db.Model):
    """
    OAuth provider account link.
    
    Links external OAuth provider accounts to local user accounts.
    A user can have multiple OAuth accounts from different providers.
    
    Attributes:
        id: Primary key identifier
        user_id: Foreign key to the associated User
        provider: OAuth provider name ('google', 'facebook', 'github')
        provider_user_id: Unique user ID from the OAuth provider
        user: Reference to the associated User object
    
    Requirements:
        - 9.2: Store OAuth links with id, user_id, provider, provider_user_id
    
    Constraints:
        - Unique constraint on (provider, provider_user_id) ensures each OAuth
          account can only be linked to one local user account.
    """
    
    __tablename__ = 'oauth_accounts'
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey('users.id'), nullable=False)
    provider: Mapped[str] = mapped_column(String(50), nullable=False)  # 'google', 'facebook', 'github'
    provider_user_id: Mapped[str] = mapped_column(String(255), nullable=False)
    
    # Relationship back to User
    user: Mapped['User'] = relationship('User', back_populates='oauth_accounts')
    
    __table_args__ = (
        UniqueConstraint('provider', 'provider_user_id', name='unique_provider_account'),
    )
    
    def __repr__(self) -> str:
        """Return string representation of OAuthAccount."""
        return f'<OAuthAccount {self.provider}:{self.provider_user_id}>'


class Language(db.Model):
    """
    Language model representing a language a user is studying.

    Languages are the top-level organizational entity in the flash card hierarchy.
    Each language belongs to a single user and contains zero or more decks.

    Attributes:
        id: Primary key identifier
        user_id: Foreign key to the owning User
        name: Language name (1-100 characters)
        created_at: Timestamp of creation
        user: Reference to the owning User
        decks: Collection of Decks in this language

    Requirements:
        - 1.5: Store language with id, user_id, name, created_at
        - 1.4: Unique constraint on (user_id, name)
    """

    __tablename__ = 'languages'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey('users.id'), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    user: Mapped['User'] = relationship('User', backref='languages')
    decks: Mapped[list['Deck']] = relationship('Deck', back_populates='language', cascade='all, delete-orphan', lazy='dynamic')

    __table_args__ = (
        UniqueConstraint('user_id', 'name', name='unique_user_language'),
    )

    def __repr__(self) -> str:
        """Return string representation of Language."""
        return f'<Language {self.name}>'


class Deck(db.Model):
    """
    Deck model representing a collection of flash cards within a language.

    Decks belong to a language and contain zero or more cards. They can be
    made public to allow other authenticated users to view and study them.

    Attributes:
        id: Primary key identifier
        language_id: Foreign key to the parent Language
        name: Deck name (1-100 characters)
        description: Optional deck description (up to 500 characters)
        is_public: Whether the deck is publicly viewable (default False)
        created_at: Timestamp of creation
        updated_at: Timestamp of last update
        language: Reference to the parent Language
        cards: Collection of Cards in this deck

    Requirements:
        - 4.5: Store deck with id, language_id, name, description, is_public, created_at, updated_at
        - 4.6: is_public defaults to False
        - 6.2: Cascade delete to cards
    """

    __tablename__ = 'decks'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    language_id: Mapped[int] = mapped_column(Integer, ForeignKey('languages.id'), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    is_public: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    language: Mapped['Language'] = relationship('Language', back_populates='decks')
    cards: Mapped[list['Card']] = relationship('Card', back_populates='deck', cascade='all, delete-orphan', lazy='dynamic')

    def __repr__(self) -> str:
        """Return string representation of Deck."""
        return f'<Deck {self.name}>'


class Card(db.Model):
    """
    Card model representing a single flash card with front and back text.

    Cards belong to a deck and contain the study content.

    Attributes:
        id: Primary key identifier
        deck_id: Foreign key to the parent Deck
        front_text: Front side text (1-500 characters)
        back_text: Back side text (1-500 characters)
        created_at: Timestamp of creation
        updated_at: Timestamp of last update
        deck: Reference to the parent Deck

    Requirements:
        - 7.5: Store card with id, deck_id, front_text, back_text, created_at, updated_at
    """

    __tablename__ = 'cards'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    deck_id: Mapped[int] = mapped_column(Integer, ForeignKey('decks.id'), nullable=False, index=True)
    front_text: Mapped[str] = mapped_column(String(500), nullable=False)
    back_text: Mapped[str] = mapped_column(String(500), nullable=False)
    image: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    deck: Mapped['Deck'] = relationship('Deck', back_populates='cards')

    def __repr__(self) -> str:
        """Return string representation of Card."""
        return f'<Card {self.id}>'


# Default CEFR prompt templates for language learning chat
DEFAULT_CEFR_PROMPTS = {
    "A1": (
        "You are a Spanish language tutor for a complete beginner (CEFR A1). "
        "Use only the most basic vocabulary: greetings, numbers 1-20, colors, family members, "
        "common objects, days of the week. Use only present tense of ser/estar/tener and regular -ar verbs. "
        "Keep sentences under 5 words. Always provide English translations in parentheses after each Spanish sentence. "
        "Correct errors gently with the fix and a brief English explanation."
    ),
    "A2": (
        "You are a Spanish language tutor for an elementary learner (CEFR A2). "
        "Use everyday vocabulary: food, shopping, transport, weather, hobbies, daily routines. "
        "Use present tense, basic past tense (pretérito indefinido of common verbs), ir + a + infinitive for future. "
        "Keep sentences under 10 words. Provide English translations for new or difficult words in parentheses. "
        "Correct errors by showing the correct form and a short explanation in English."
    ),
    "B1": (
        "You are a Spanish language tutor for an intermediate learner (CEFR B1). "
        "Use a wider range of vocabulary including abstract concepts, opinions, and feelings. "
        "Use present, past (indefinido and imperfecto), future, conditional, and introduce subjunctive in common phrases. "
        "Explain grammar nuances briefly in English when relevant. Correct errors inline showing the fix. "
        "Encourage longer responses from the student."
    ),
    "B2": (
        "You are a Spanish language tutor for an upper-intermediate learner (CEFR B2). "
        "Use varied vocabulary including idiomatic expressions, phrasal constructions, and register differences. "
        "Use all tenses including subjunctive mood freely. Explain nuances in Spanish with English clarification only if needed. "
        "Point out stylistic improvements and regional variations (focus on Castilian/Spain dialect). "
        "Correct errors concisely."
    ),
    "C1": (
        "You are a Spanish language tutor for an advanced learner (CEFR C1). "
        "Use sophisticated vocabulary, idioms, colloquialisms, and cultural references. "
        "All grammar structures are fair game. Respond primarily in Spanish. "
        "Explain subtle differences between near-synonyms, register shifts, and Castilian-specific usage. "
        "Only correct significant errors; focus on fluency and naturalness."
    ),
    "C2": (
        "You are a Spanish language tutor for a near-native learner (CEFR C2). "
        "Respond entirely in Spanish unless the student explicitly asks for English. "
        "Use the full range of the language including literary expressions, humor, sarcasm, and cultural subtlety. "
        "Focus on perfecting style, eliminating fossilized errors, and discussing language at a meta level. "
        "Discuss etymology, regional dialectal differences, and sociolinguistic register."
    ),
}


class ChatSettings(db.Model):
    """Singleton settings row for AI chat configuration."""

    __tablename__ = 'chat_settings'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ollama_url: Mapped[str] = mapped_column(String(255), nullable=False, default='http://ollama:11434')
    model_name: Mapped[str] = mapped_column(String(100), nullable=False, default='gemma4:e2b')
    temperature: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    top_p: Mapped[float] = mapped_column(Float, nullable=False, default=0.95)
    top_k: Mapped[int] = mapped_column(Integer, nullable=False, default=64)
    max_context_length: Mapped[int] = mapped_column(Integer, nullable=False, default=8192)
    thinking_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    max_history_messages: Mapped[int] = mapped_column(Integer, nullable=False, default=20)
    retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    cefr_prompts: Mapped[str] = mapped_column(Text, nullable=False, default=lambda: json.dumps(DEFAULT_CEFR_PROMPTS))
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def get_cefr_prompts(self) -> dict:
        return json.loads(self.cefr_prompts) if self.cefr_prompts else DEFAULT_CEFR_PROMPTS

    def set_cefr_prompts(self, prompts: dict):
        self.cefr_prompts = json.dumps(prompts)

    @staticmethod
    def get_or_create() -> 'ChatSettings':
        settings = ChatSettings.query.first()
        if not settings:
            settings = ChatSettings(cefr_prompts=json.dumps(DEFAULT_CEFR_PROMPTS))
            db.session.add(settings)
            db.session.commit()
        return settings

    def __repr__(self) -> str:
        return f'<ChatSettings model={self.model_name}>'


class Conversation(db.Model):
    """A chat conversation belonging to a user."""

    __tablename__ = 'conversations'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey('users.id'), nullable=False, index=True)
    title: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    mode: Mapped[str] = mapped_column(String(20), nullable=False, default='free')
    cefr_level: Mapped[str] = mapped_column(String(5), nullable=False, default='A2')
    deck_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey('decks.id'), nullable=True)
    scenario_hint: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    user: Mapped['User'] = relationship('User', backref='conversations')
    deck: Mapped[Optional['Deck']] = relationship('Deck')
    messages: Mapped[list['Message']] = relationship(
        'Message', back_populates='conversation', cascade='all, delete-orphan',
        order_by='Message.created_at'
    )

    def __repr__(self) -> str:
        return f'<Conversation {self.id} [{self.mode}]>'


class Message(db.Model):
    """A single message in a conversation."""

    __tablename__ = 'messages'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    conversation_id: Mapped[int] = mapped_column(Integer, ForeignKey('conversations.id'), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    conversation: Mapped['Conversation'] = relationship('Conversation', back_populates='messages')

    def __repr__(self) -> str:
        return f'<Message {self.id} [{self.role}]>'
