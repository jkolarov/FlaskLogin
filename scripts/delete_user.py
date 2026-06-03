#!/usr/bin/env python
import sys
sys.path.insert(0, '/app')
from app import create_app
from app.models import db, User

app = create_app()
with app.app_context():
    u = User.query.filter_by(email='jorokolarov@gmail.com').first()
    if u:
        db.session.delete(u)
        db.session.commit()
        print('Deleted jorokolarov@gmail.com')
    else:
        print('User not found')
