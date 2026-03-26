# CLI Management Script - cli.py
"""
Management CLI for the passkey authentication system.
Usage: python cli.py [command]
"""

import asyncio
import click
from sqlalchemy.orm import Session
from database import SessionLocal, engine
from models import Base, User, Passkey
from security import SecurityService
from datetime import datetime

@click.group()
def cli():
    """Passkey Authentication Management CLI"""
    pass

@cli.command()
def init_db():
    """Initialize database tables"""
    Base.metadata.create_all(bind=engine)
    click.echo("Database initialized successfully!")

@cli.command()
def create_admin():
    """Create admin user (for testing purposes)"""
    db = SessionLocal()
    try:
        email = click.prompt("Admin email")
        username = click.prompt("Admin username") 
        display_name = click.prompt("Admin display name")
        
        # Check if user exists
        if db.query(User).filter(User.email == email).first():
            click.echo("User already exists!")
            return
            
        user = User(
            email=email,
            username=username,
            display_name=display_name,
            user_handle=SecurityService.generate_user_handle(),
            is_verified=True,
            is_active=True
        )
        
        db.add(user)
        db.commit()
        
        click.echo(f"Admin user created with ID: {user.id}")
        
    finally:
        db.close()

@cli.command()
@click.argument('user_id', type=int)
def delete_user(user_id):
    """Delete a user and all associated data"""
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            click.echo("User not found!")
            return
            
        if click.confirm(f"Are you sure you want to delete user {user.email}?"):
            db.delete(user)
            db.commit()
            click.echo("User deleted successfully!")
            
    finally:
        db.close()

@cli.command()
def list_users():
    """List all users"""
    db = SessionLocal()
    try:
        users = db.query(User).all()
        for user in users:
            passkey_count = db.query(Passkey).filter(Passkey.user_id == user.id).count()
            click.echo(f"ID: {user.id}, Email: {user.email}, Username: {user.username}, "
                      f"Passkeys: {passkey_count}, Active: {user.is_active}, "
                      f"Created: {user.created_at}")
    finally:
        db.close()

@cli.command()
def cleanup_expired_sessions():
    """Clean up expired sessions"""
    from models import UserSession
    db = SessionLocal()
    try:
        expired_count = db.query(UserSession).filter(
            UserSession.expires_at < datetime.utcnow()
        ).count()
        
        db.query(UserSession).filter(
            UserSession.expires_at < datetime.utcnow()
        ).delete()
        
        db.commit()
        click.echo(f"Cleaned up {expired_count} expired sessions")
        
    finally:
        db.close()

if __name__ == '__main__':
    cli()