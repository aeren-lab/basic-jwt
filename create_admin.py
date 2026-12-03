from getpass import getpass

from app.core.database import SessionLocal
from app.core.security import hashpassword
from app.models.auth import UserAuth


def create_admin() -> None:
    email = input("Admin email: ").strip()
    if not email:
        print("Error: Email cannot be empty.")
        return

    password = getpass("Admin password: ")
    if len(password) < 8:
        print("Error: Password must be at least 8 characters long.")
        return

    db = SessionLocal()
    try:
        existing_user = db.query(UserAuth).filter(UserAuth.email == email).first()
        if existing_user:
            print(f"User '{email}' already exists.")
            return

        admin_user = UserAuth(
            email=email,
            hashed_password=hashpassword(password),
            role="admin",
            is_active=True,
            is_verified=True,
        )
        db.add(admin_user)
        db.commit()
        print(f"Admin user '{email}' created successfully!")
    finally:
        db.close()


if __name__ == "__main__":
    create_admin()
