"""Entry point: python run.py  (binds 0.0.0.0:2137 per spec servers.url)."""
import uvicorn

from app.config import settings

if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        log_level="info",
    )
