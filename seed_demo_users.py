from app.core.database import SessionLocal
from app.core.security import hashpassword
from app.models.auth import UserAuth

DEMO_USERS = [
    ("admin@demo.com", "DemoPass123!", "admin"),
    ("moderator@demo.com", "DemoPass123!", "moderator"),
    ("user@demo.com", "DemoPass123!", "user"),
]


def seed_demo_users() -> None:
    db = SessionLocal()
    try:
        for email, password, role in DEMO_USERS:
            existing = db.query(UserAuth).filter(UserAuth.email == email).first()
            if existing:
                existing.role = role
                existing.is_active = True
                existing.is_verified = True
                print(f"Updated existing demo user: {email} ({role})")
            else:
                db.add(
                    UserAuth(
                        email=email,
                        hashed_password=hashpassword(password),
                        role=role,
                        is_active=True,
                        is_verified=True,
                    )
                )
                print(f"Created demo user: {email} ({role})")
        db.commit()
    finally:
        db.close()


if __name__ == "__main__":
    seed_demo_users()
