from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)
from hashlib import sha256

import asyncio
import base64
import secrets
import subprocess
import time
from pathlib import Path
from typing import Any, LiteralString, cast
import psycopg
from psycopg.abc import Params, QueryNoTemplate
from psycopg_pool import AsyncConnectionPool

keys_dir = Path(__file__).resolve().parent.parent / "keys"
db_dir = Path(__file__).resolve().parent.parent / "db"
db_connection_str = "postgresql://postgres:secret@localhost:5433/postgres" # PORT 5433 NOT 5432 !!!!!!!!
connection_pool: AsyncConnectionPool[Any] | None = None
connection_pool_lock = asyncio.Lock()

# load from file (can change to be more secure later)
def get_server_private_key() -> MLDSA65PrivateKey:
    server_private_key_pem_bytes = (keys_dir / "server_private.pem").read_bytes()
    server_private_key = load_pem_private_key(
        server_private_key_pem_bytes,
        password=None,
    )
    assert isinstance(server_private_key, MLDSA65PrivateKey)

    return server_private_key

# load from file
def get_server_public_key() -> MLDSA65PublicKey:
    server_public_key_pem_bytes = (keys_dir / "server_public.pem").read_bytes()
    server_public_key = load_pem_public_key(server_public_key_pem_bytes)
    assert isinstance(server_public_key, MLDSA65PublicKey)
    
    return server_public_key

def b64_to_bytes(value_b64: str | bytes) -> bytes:
    return base64.b64decode(value_b64, validate=True)

def bytes_to_b64(value_bytes: bytes) -> str:
    return base64.b64encode(value_bytes).decode("ascii")

def to_ascii_str(value: str | bytes) -> str:
    return value.decode("ascii") if isinstance(value, bytes) else value

def generate_random_b64(nbytes: int) -> str:
    return bytes_to_b64(secrets.token_bytes(nbytes))

def verify_signature(public_key: MLDSA65PublicKey, signature_bytes: bytes, message_bytes: bytes) -> bool:
    try:
        public_key.verify(signature_bytes, message_bytes)
        return True
    except InvalidSignature:
        return False

def sign(private_key: MLDSA65PrivateKey, message_bytes: bytes) -> bytes:
    return private_key.sign(message_bytes)

def hash_bytes(message_bytes: bytes) -> str:
    return sha256(message_bytes).hexdigest()

def cast_pem_b64_to_private_key(private_key_pem_b64: str | bytes) -> MLDSA65PrivateKey:
    private_key_pem_bytes = b64_to_bytes(private_key_pem_b64)
    private_key = load_pem_private_key(private_key_pem_bytes, None)
    if not isinstance(private_key, MLDSA65PrivateKey):
        raise ValueError("not MLDSA65 private key")
    return private_key

def cast_pem_b64_to_public_key(public_key_pem_b64: str | bytes) -> MLDSA65PublicKey:
    public_key_pem_bytes = b64_to_bytes(public_key_pem_b64)
    public_key = load_pem_public_key(public_key_pem_bytes)
    if not isinstance(public_key, MLDSA65PublicKey):
        raise ValueError("not MLDSA65 public key")
    return public_key

def sql_init():
    sql_file = db_dir / "schema.sql"

    subprocess.run(["docker", "rm", "-f", "gobbledygook_db"], stderr=subprocess.DEVNULL)
    subprocess.run([
        "docker", "run", "--name", "gobbledygook_db",
        "-e", "POSTGRES_PASSWORD=secret",
        "-p", "5433:5432", # 5433 not 5432
        "-d", "postgres",
    ], check=True)

    last_err = None
    for i in range(30):
        try:
            with psycopg.connect(db_connection_str):
                break
        except psycopg.OperationalError as e:
            last_err = e
            time.sleep(1)
    else:
        raise TimeoutError(f"PSQL server did not start :/, error: {last_err}")

    # fill with schema.sql
    sql = cast(LiteralString, sql_file.read_text(encoding="utf-8"))
    with psycopg.connect(db_connection_str, autocommit=True) as conn:
        conn.execute(sql)

    print(" - sql server started with schema.sql in it - ")

    sql_init_test_data()

def sql_init_test_data():
    test_data_file = db_dir / "seeds" / "dev_data.sql"

    sql = cast(LiteralString, test_data_file.read_text(encoding="utf-8"))
    with psycopg.connect(db_connection_str, autocommit=True) as conn:
        conn.execute(sql)

    print(" - added test data from dev_data.sql to db - ")

      
# async db
async def open_connection_pool() -> AsyncConnectionPool[Any]:
    print(" - opening db connection pool - ")
    global connection_pool
    if connection_pool is not None:
        return connection_pool
    async with connection_pool_lock:
        if connection_pool is not None:
            return connection_pool
        pool: AsyncConnectionPool[Any] = AsyncConnectionPool(
            conninfo=db_connection_str,
            open=False,
        )
        await pool.open()
        await pool.wait()
        connection_pool = pool
        return pool

async def close_connection_pool() -> None:
    print(" - closing db connection pool - ")
    global connection_pool
    if connection_pool is not None:
        await connection_pool.close()
        connection_pool = None

# await needed everywhere
async def sql_query(query: QueryNoTemplate, params: Params | None = None) -> list[tuple[Any, ...]]:
    pool = await open_connection_pool()
    async with pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(query, params)
            if cur.description is None:
                return []
            return await cur.fetchall()