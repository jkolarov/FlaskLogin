"""
WTForms form classes for flash card management.

This module provides form classes for creating and editing
languages, decks, and cards with appropriate validation.

Requirements addressed:
- 1.2: Language name between 1 and 100 characters
- 4.2: Deck name between 1 and 100 characters
- 4.3: Optional deck description up to 500 characters
- 7.2: Card front text between 1 and 500 characters
- 7.3: Card back text between 1 and 500 characters
"""

from flask_wtf import FlaskForm
from flask_wtf.file import FileAllowed
from wtforms import StringField, TextAreaField, BooleanField, FileField, SubmitField
from wtforms.validators import DataRequired, Length, Optional


class LanguageForm(FlaskForm):
    """
    Form for creating and editing a language.

    Validates:
    - Name is required and between 1 and 100 characters

    Requirements:
        - 1.2: Require language name between 1 and 100 characters
        - 1.3: Reject empty language name with validation error
    """

    name = StringField(
        'Name',
        validators=[
            DataRequired(message='Language name is required.'),
            Length(min=1, max=100, message='Language name must be between 1 and 100 characters.')
        ]
    )

    submit = SubmitField('Save')


class DeckForm(FlaskForm):
    """
    Form for creating and editing a deck.

    Validates:
    - Name is required and between 1 and 100 characters
    - Description is optional, max 500 characters
    - is_public is a boolean toggle (defaults to False)

    Requirements:
        - 4.2: Require deck name between 1 and 100 characters
        - 4.3: Allow optional description up to 500 characters
        - 4.6: Default is_public to False
    """

    name = StringField(
        'Name',
        validators=[
            DataRequired(message='Deck name is required.'),
            Length(min=1, max=100, message='Deck name must be between 1 and 100 characters.')
        ]
    )

    description = TextAreaField(
        'Description',
        validators=[
            Optional(),
            Length(max=500, message='Description must be 500 characters or fewer.')
        ]
    )

    is_public = BooleanField('Make this deck public')

    submit = SubmitField('Save')


class CardForm(FlaskForm):
    """
    Form for creating and editing a flash card.

    Validates:
    - Front text is required and between 1 and 500 characters
    - Back text is required and between 1 and 500 characters

    Requirements:
        - 7.2: Require front text between 1 and 500 characters
        - 7.3: Require back text between 1 and 500 characters
        - 7.4: Reject missing required fields with validation errors
    """

    front_text = TextAreaField(
        'Front Text',
        validators=[
            DataRequired(message='Front text is required.'),
            Length(min=1, max=500, message='Front text must be between 1 and 500 characters.')
        ]
    )

    back_text = TextAreaField(
        'Back Text',
        validators=[
            DataRequired(message='Back text is required.'),
            Length(min=1, max=500, message='Back text must be between 1 and 500 characters.')
        ]
    )

    image = FileField(
        'Image',
        validators=[
            Optional(),
            FileAllowed(['jpg', 'jpeg', 'png', 'gif', 'webp'], 'Only image files are allowed (jpg, jpeg, png, gif, webp).')
        ]
    )

    remove_image = BooleanField('Remove image')

    submit = SubmitField('Save')
