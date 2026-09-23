"""
Cards blueprint for flash card management.

This module provides routes for managing languages, decks, and cards:
- Language CRUD operations
- Deck CRUD operations
- Card CRUD operations
- Study mode
- Public deck browsing

Requirements addressed:
- 1.x: Language management
- 4.x–6.x: Deck management
- 7.x–9.x: Card management
- 10.x: Study mode
- 11.x: Public deck sharing
"""

from flask import Blueprint

# Create the cards blueprint
cards_bp = Blueprint('cards', __name__, url_prefix='/cards')

# Import routes after blueprint creation to avoid circular imports
from app.cards import routes  # noqa: F401, E402
