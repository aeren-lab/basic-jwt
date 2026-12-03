from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rate_limiter import limiter
from app.routers import auth

app = FastAPI(
    title="FastAPI JWT Auth API",
    description="Production-ready Authentication & Authorization API with JWT, Refresh Rotation, RBAC, Multi-Device Sessions, Login History, Rate Limiting, and Brute-Force Protection.",
    version="1.0.0",
)

origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, 
_rate_limit_exceeded_handler) # type: ignore[arg-type]

app.include_router(auth.router)

@app.get("/")
def home():
    return {
        "message":"welcome to home"
    }

@app.get("/ui", include_in_schema=False)
def frontend_ui():
    return FileResponse("frontend/index.html", headers={"Cache-Control": "no-store"})

@app.get("/health")
def health_check(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        return {"status": "healthy", "database": "connected"}
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable"
        )


