"""
Card service for flash card management operations.

This module provides the CardService class that handles all business logic
for languages, decks, and cards in the flash card system.

Requirements addressed:
- 1.1–1.5: Language creation and storage
- 2.1–2.3: Language listing
- 3.1–3.4: Language edit/delete with ownership enforcement
- 4.1–4.6: Deck creation
- 5.1–5.3: Deck listing with ownership
- 6.1–6.3: Deck edit/delete with ownership
- 7.1–7.5: Card creation
- 8.1–8.3: Card listing with ownership/public access
- 9.1–9.3: Card edit/delete with ownership
- 11.1–11.6: Public deck sharing
- 12.1–12.5: Ownership enforcement
- 13.1–13.3: Input sanitization
"""

import logging
import os
import uuid
from typing import List, Optional, Tuple

from sqlalchemy.exc import IntegrityError

from app.models import db, Language, Deck, Card
from app.utils.sanitization import sanitize_string

logger = logging.getLogger(__name__)


class CardService:
    """Service for flash card management operations.

    Provides static methods for CRUD operations on languages, decks, and cards.
    All write operations and private-read operations enforce ownership by walking
    the resource hierarchy up to the owning Language and comparing user_id.

    Follows the same static-method pattern as UserService.
    """

    ALLOWED_EXTENSIONS = {'.jpg', '.jpeg', '.png', '.gif', '.webp'}

    # ------------------------------------------------------------------ #
    #  Image handling methods
    # ------------------------------------------------------------------ #

    @staticmethod
    def allowed_file(filename: str) -> bool:
        """Check if a filename has an allowed image extension.

        Args:
            filename: The original filename to check.

        Returns:
            True if the extension is in the allowed set, False otherwise.
        """
        ext = os.path.splitext(filename)[1].lower()
        return ext in CardService.ALLOWED_EXTENSIONS

    @staticmethod
    def save_image(file, upload_folder: str) -> str:
        """Validate extension, generate UUID filename, save file to disk.

        Args:
            file: A file-like object (e.g., from request.files).
            upload_folder: The directory to save the file in.

        Returns:
            The generated filename (e.g., 'a1b2c3d4...png').

        Raises:
            ValueError: If the file extension is not allowed.
        """
        original_filename = file.filename or ''
        ext = os.path.splitext(original_filename)[1].lower()
        if ext not in CardService.ALLOWED_EXTENSIONS:
            raise ValueError(f"File extension '{ext}' is not allowed.")
        new_filename = f"{uuid.uuid4().hex}{ext}"
        file.save(os.path.join(upload_folder, new_filename))
        return new_filename

    @staticmethod
    def delete_image(filename: str, upload_folder: str) -> None:
        """Delete an image file from disk.

        Args:
            filename: The filename to delete.
            upload_folder: The directory containing the file.
        """
        try:
            os.remove(os.path.join(upload_folder, filename))
        except FileNotFoundError:
            logger.warning("Image file not found during deletion: %s", filename)

    @staticmethod
    def delete_card_images(card: Card, upload_folder: str) -> None:
        """Delete the image for a card if it exists.

        Args:
            card: The Card object.
            upload_folder: The directory containing image files.
        """
        if card.image:
            CardService.delete_image(card.image, upload_folder)

    # ------------------------------------------------------------------ #
    #  Language methods (Task 3.1)
    # ------------------------------------------------------------------ #

    @staticmethod
    def get_languages_for_user(user_id: int) -> List[Language]:
        """Return all languages owned by the given user.

        Args:
            user_id: The owning user's id.

        Returns:
            List of Language objects belonging to the user.
        """
        return Language.query.filter_by(user_id=user_id).all()

    @staticmethod
    def get_all_languages() -> List[Language]:
        """Return all languages across all users (admin use)."""
        return Language.query.all()

    @staticmethod
    def get_all_decks() -> List[Deck]:
        """Return all decks across all users (admin use)."""
        return Deck.query.join(Language).all()

    @staticmethod
    def get_language(language_id: int, user_id: int, is_admin: bool = False) -> Optional[Language]:
        """Return a language if owned by the given user.

        Args:
            language_id: The language's primary key.
            user_id: The requesting user's id.
            is_admin: If True, skip ownership check.

        Returns:
            The Language object if found and owned by the user, None if not found.

        Raises:
            PermissionError: If the language exists but is not owned by the user.
        """
        language = db.session.get(Language, language_id)
        if language is None:
            return None
        if not is_admin and language.user_id != user_id:
            raise PermissionError("You do not own this language.")
        return language

    @staticmethod
    def create_language(user_id: int, name: str) -> Language:
        """Create a new language for the given user.

        The name is sanitized before storage. If a language with the same
        name already exists for this user, a ValueError is raised (caught
        from the database UniqueConstraint).

        Args:
            user_id: The owning user's id.
            name: The language name (1–100 characters after sanitization).

        Returns:
            The newly created Language object.

        Raises:
            ValueError: If the sanitized name is empty or a duplicate exists.
        """
        sanitized_name = sanitize_string(name, max_length=100)
        if not sanitized_name:
            raise ValueError("Language name cannot be empty.")

        language = Language(user_id=user_id, name=sanitized_name)
        db.session.add(language)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            raise ValueError("A language with this name already exists.")
        return language

    @staticmethod
    def update_language(language_id: int, user_id: int, name: str, is_admin: bool = False) -> Optional[Language]:
        """Update a language's name with ownership check.

        Args:
            language_id: The language's primary key.
            user_id: The requesting user's id.
            name: The new language name.
            is_admin: If True, skip ownership check.

        Returns:
            The updated Language object, or None if not found.

        Raises:
            PermissionError: If the language is not owned by the user.
            ValueError: If the sanitized name is empty or a duplicate exists.
        """
        language = CardService.get_language(language_id, user_id, is_admin=is_admin)
        if language is None:
            return None

        sanitized_name = sanitize_string(name, max_length=100)
        if not sanitized_name:
            raise ValueError("Language name cannot be empty.")

        language.name = sanitized_name
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            raise ValueError("A language with this name already exists.")
        return language

    @staticmethod
    def delete_language(language_id: int, user_id: int, upload_folder: Optional[str] = None, is_admin: bool = False) -> bool:
        """Delete a language and all its decks/cards (cascade), cleaning up image files.

        Args:
            language_id: The language's primary key.
            user_id: The requesting user's id.
            upload_folder: The directory containing image files.
            is_admin: If True, skip ownership check.

        Returns:
            True if deleted, False if not found.

        Raises:
            PermissionError: If the language is not owned by the user.
        """
        language = CardService.get_language(language_id, user_id, is_admin=is_admin)
        if language is None:
            return False

        if upload_folder:
            for deck in Deck.query.filter_by(language_id=language_id).all():
                for card in Card.query.filter_by(deck_id=deck.id).all():
                    CardService.delete_card_images(card, upload_folder)

        db.session.delete(language)
        db.session.commit()
        return True

    # ------------------------------------------------------------------ #
    #  Deck methods (Task 3.2)
    # ------------------------------------------------------------------ #

    @staticmethod
    def get_decks_for_language(language_id: int, user_id: int, is_admin: bool = False) -> List[Deck]:
        """Return all decks for a language, with ownership check.

        Args:
            language_id: The parent language's primary key.
            user_id: The requesting user's id.
            is_admin: If True, skip ownership check.

        Returns:
            List of Deck objects in the language.

        Raises:
            PermissionError: If the language is not owned by the user.
        """
        language = CardService.get_language(language_id, user_id, is_admin=is_admin)
        if language is None:
            return []
        return Deck.query.filter_by(language_id=language_id).all()

    @staticmethod
    def get_deck(deck_id: int, user_id: int, is_admin: bool = False) -> Optional[Deck]:
        """Return a deck if the user owns it or it is public.

        Args:
            deck_id: The deck's primary key.
            user_id: The requesting user's id.
            is_admin: If True, skip ownership check.

        Returns:
            The Deck object if accessible, None if not found.

        Raises:
            PermissionError: If the deck is private and not owned by the user.
        """
        deck = db.session.get(Deck, deck_id)
        if deck is None:
            return None
        if is_admin or deck.language.user_id == user_id:
            return deck
        if deck.is_public:
            return deck
        raise PermissionError("You do not have access to this deck.")

    @staticmethod
    def get_deck_for_edit(deck_id: int, user_id: int, is_admin: bool = False) -> Optional[Deck]:
        """Return a deck only if the user owns it (for write operations).

        Args:
            deck_id: The deck's primary key.
            user_id: The requesting user's id.
            is_admin: If True, skip ownership check.

        Returns:
            The Deck object if owned, None if not found.

        Raises:
            PermissionError: If the deck is not owned by the user.
        """
        deck = db.session.get(Deck, deck_id)
        if deck is None:
            return None
        if not is_admin and deck.language.user_id != user_id:
            raise PermissionError("You do not own this deck.")
        return deck

    @staticmethod
    def create_deck(
        language_id: int,
        user_id: int,
        name: str,
        description: str = "",
        is_public: bool = False,
        is_admin: bool = False,
    ) -> Deck:
        """Create a new deck under an owned language.

        Args:
            language_id: The parent language's primary key.
            user_id: The requesting user's id.
            name: The deck name (1–100 characters).
            description: Optional deck description (up to 500 characters).
            is_public: Whether the deck is publicly viewable.

        Returns:
            The newly created Deck object.

        Raises:
            PermissionError: If the language is not owned by the user.
            ValueError: If the language is not found or the name is empty.
        """
        language = CardService.get_language(language_id, user_id, is_admin=is_admin)
        if language is None:
            raise ValueError("Language not found.")

        sanitized_name = sanitize_string(name, max_length=100)
        if not sanitized_name:
            raise ValueError("Deck name cannot be empty.")

        sanitized_description = sanitize_string(description, max_length=500) if description else None

        deck = Deck(
            language_id=language_id,
            name=sanitized_name,
            description=sanitized_description,
            is_public=is_public,
        )
        db.session.add(deck)
        db.session.commit()
        return deck

    @staticmethod
    def update_deck(
        deck_id: int,
        user_id: int,
        name: str,
        description: str = "",
        is_public: bool = False,
        is_admin: bool = False,
    ) -> Optional[Deck]:
        """Update a deck with ownership check.

        Args:
            deck_id: The deck's primary key.
            user_id: The requesting user's id.
            name: The new deck name.
            description: The new deck description.
            is_public: The new public flag.

        Returns:
            The updated Deck object, or None if not found.

        Raises:
            PermissionError: If the deck is not owned by the user.
            ValueError: If the sanitized name is empty.
        """
        deck = CardService.get_deck_for_edit(deck_id, user_id, is_admin=is_admin)
        if deck is None:
            return None

        sanitized_name = sanitize_string(name, max_length=100)
        if not sanitized_name:
            raise ValueError("Deck name cannot be empty.")

        deck.name = sanitized_name
        deck.description = sanitize_string(description, max_length=500) if description else None
        deck.is_public = is_public
        db.session.commit()
        return deck

    @staticmethod
    def delete_deck(deck_id: int, user_id: int, upload_folder: Optional[str] = None, is_admin: bool = False) -> bool:
        """Delete a deck and all its cards (cascade), cleaning up image files.

        Args:
            deck_id: The deck's primary key.
            user_id: The requesting user's id.
            upload_folder: The directory containing image files.

        Returns:
            True if deleted, False if not found.

        Raises:
            PermissionError: If the deck is not owned by the user.
        """
        deck = CardService.get_deck_for_edit(deck_id, user_id, is_admin=is_admin)
        if deck is None:
            return False

        if upload_folder:
            for card in Card.query.filter_by(deck_id=deck_id).all():
                CardService.delete_card_images(card, upload_folder)

        db.session.delete(deck)
        db.session.commit()
        return True

    # ------------------------------------------------------------------ #
    #  Card methods (Task 3.3)
    # ------------------------------------------------------------------ #

    @staticmethod
    def get_cards_for_deck(deck_id: int, user_id: int, is_admin: bool = False) -> List[Card]:
        """Return all cards in a deck (owner or public deck).

        Args:
            deck_id: The parent deck's primary key.
            user_id: The requesting user's id.

        Returns:
            List of Card objects in the deck.

        Raises:
            PermissionError: If the deck is private and not owned by the user.
        """
        deck = CardService.get_deck(deck_id, user_id, is_admin=is_admin)
        if deck is None:
            return []
        return Card.query.filter_by(deck_id=deck_id).all()

    @staticmethod
    def get_card_for_edit(card_id: int, user_id: int, is_admin: bool = False) -> Optional[Card]:
        """Return a card only if the user owns the parent deck.

        Args:
            card_id: The card's primary key.
            user_id: The requesting user's id.
            is_admin: If True, skip ownership check.

        Returns:
            The Card object if owned, None if not found.

        Raises:
            PermissionError: If the user does not own the parent deck.
        """
        card = db.session.get(Card, card_id)
        if card is None:
            return None
        if not is_admin and card.deck.language.user_id != user_id:
            raise PermissionError("You do not own this card.")
        return card

    @staticmethod
    def create_card(
        deck_id: int, user_id: int, front_text: str, back_text: str,
        image: Optional[str] = None, is_admin: bool = False
    ) -> Card:
        """Create a new card in an owned deck.

        Args:
            deck_id: The parent deck's primary key.
            user_id: The requesting user's id.
            front_text: The front side text (1–500 characters).
            back_text: The back side text (1–500 characters).
            image: Optional filename for the card image.

        Returns:
            The newly created Card object.

        Raises:
            PermissionError: If the deck is not owned by the user.
            ValueError: If the deck is not found or text fields are empty.
        """
        deck = CardService.get_deck_for_edit(deck_id, user_id, is_admin=is_admin)
        if deck is None:
            raise ValueError("Deck not found.")

        sanitized_front = sanitize_string(front_text, max_length=500)
        sanitized_back = sanitize_string(back_text, max_length=500)

        if not sanitized_front:
            raise ValueError("Front text cannot be empty.")
        if not sanitized_back:
            raise ValueError("Back text cannot be empty.")

        card = Card(
            deck_id=deck_id,
            front_text=sanitized_front,
            back_text=sanitized_back,
            image=image,
        )
        db.session.add(card)
        db.session.commit()
        return card

    @staticmethod
    def update_card(
        card_id: int, user_id: int, front_text: str, back_text: str,
        image: Optional[str] = None, remove_image: bool = False,
        is_admin: bool = False
    ) -> Tuple[Optional[Card], List[str]]:
        """Update a card with ownership check, handling image replace/remove/preserve.

        Args:
            card_id: The card's primary key.
            user_id: The requesting user's id.
            front_text: The new front side text.
            back_text: The new back side text.
            image: New image filename (replace), or None.
            remove_image: If True and no new image, remove existing.

        Returns:
            A tuple of (updated Card or None, list of old filenames to delete).

        Raises:
            PermissionError: If the user does not own the parent deck.
            ValueError: If the sanitized text fields are empty.
        """
        card = CardService.get_card_for_edit(card_id, user_id, is_admin=is_admin)
        if card is None:
            return None, []

        sanitized_front = sanitize_string(front_text, max_length=500)
        sanitized_back = sanitize_string(back_text, max_length=500)

        if not sanitized_front:
            raise ValueError("Front text cannot be empty.")
        if not sanitized_back:
            raise ValueError("Back text cannot be empty.")

        card.front_text = sanitized_front
        card.back_text = sanitized_back

        old_filenames = []

        # Handle image: replace, remove, or preserve
        if image:
            if card.image:
                old_filenames.append(card.image)
            card.image = image
        elif remove_image:
            if card.image:
                old_filenames.append(card.image)
            card.image = None

        db.session.commit()
        return card, old_filenames

    @staticmethod
    def delete_card(card_id: int, user_id: int, upload_folder: Optional[str] = None, is_admin: bool = False) -> bool:
        """Delete a card with ownership check, cleaning up image files.

        Args:
            card_id: The card's primary key.
            user_id: The requesting user's id.
            upload_folder: The directory containing image files.

        Returns:
            True if deleted, False if not found.

        Raises:
            PermissionError: If the user does not own the parent deck.
        """
        card = CardService.get_card_for_edit(card_id, user_id, is_admin=is_admin)
        if card is None:
            return False

        if upload_folder:
            CardService.delete_card_images(card, upload_folder)

        db.session.delete(card)
        db.session.commit()
        return True

    # ------------------------------------------------------------------ #
    #  Public / Study methods (Task 3.4)
    # ------------------------------------------------------------------ #

    @staticmethod
    def get_public_decks() -> List[Deck]:
        """Return all public decks with language and owner info.

        Eagerly loads the language and user relationships so callers can
        access deck.language.name and deck.language.user.email without
        additional queries.

        Returns:
            List of public Deck objects.
        """
        return (
            Deck.query
            .filter_by(is_public=True)
            .join(Language)
            .all()
        )

    @staticmethod
    def get_deck_for_study(deck_id: int, user_id: int, is_admin: bool = False) -> Optional[Deck]:
        """Return a deck for study mode if the user owns it or it is public.

        This is functionally identical to get_deck but named separately for
        clarity in route handlers.

        Args:
            deck_id: The deck's primary key.
            user_id: The requesting user's id.
            is_admin: If True, skip ownership check.

        Returns:
            The Deck object if accessible, None if not found.

        Raises:
            PermissionError: If the deck is private and not owned by the user.
        """
        return CardService.get_deck(deck_id, user_id, is_admin=is_admin)
