import asyncio
from contextlib import asynccontextmanager
import importlib
import pkgutil
import sys
from pathlib import Path
from util import close_connection_pool, open_connection_pool, sql_init

root = Path(__file__).resolve().parent.parent
for path in (str(root), str(root / "api" / "src")):
    if path not in sys.path:
        sys.path.insert(0, path)

import uvicorn
from openapi_server.main import app
from openapi_server.security_api import get_token_bearer_http_authentication

from src.exceptions import register_exception_handlers
from src.security import verify_bearer_token

for _, module_name, _ in pkgutil.iter_modules([str(Path(__file__).resolve().parent)]):
    if module_name != "main":
        importlib.import_module(f"src.{module_name}")

app.dependency_overrides[get_token_bearer_http_authentication] = verify_bearer_token

register_exception_handlers(app)

@asynccontextmanager
async def lifespan(app):
    await open_connection_pool()
    try:
        yield
    finally: # server stoppedd
        await close_connection_pool()

app.router.lifespan_context = lifespan

if __name__ == "__main__":
    sql_init()
    config = uvicorn.Config(app, host="127.0.0.1", port=2137, log_level="debug")
    server = uvicorn.Server(config)
    loop_factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    asyncio.run(server.serve(), loop_factory=loop_factory)
