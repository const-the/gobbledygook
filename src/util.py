from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)

import subprocess
import time
from typing import Any, LiteralString, cast
import psycopg
from psycopg.abc import Params, QueryNoTemplate
from pathlib import Path

keys_dir = Path(__file__).resolve().parent.parent / "keys"
db_dir = Path(__file__).resolve().parent.parent / "db"
db_connection_str = "postgresql://postgres:secret@localhost:5433/postgres"


# load from file (can change to be more secure later)
def get_server_private_key() -> MLDSA65PrivateKey:
    private_key = load_pem_private_key(
        (keys_dir / "server_private.pem").read_bytes(),
        password=None,
    )
    assert isinstance(private_key, MLDSA65PrivateKey)

    return private_key

# load from file
def get_server_public_key() -> MLDSA65PublicKey:
    public_key = load_pem_public_key(
        (keys_dir / "server_public.pem").read_bytes()
    )
    assert isinstance(public_key, MLDSA65PublicKey)
    
    return public_key

def verify_signature(public_key: MLDSA65PublicKey, signature, message):
    try:
        public_key.verify(signature, message)
        return True
    except InvalidSignature:
        return False

def sign(private_key: MLDSA65PrivateKey, message):
    return private_key.sign(message)

def sql_init():
    sql_file = db_dir / "schema.sql"

    subprocess.run(["docker", "rm", "-f", "gobbledygook_db"], stderr=subprocess.DEVNULL)
    subprocess.run([
        "docker", "run", "--name", "gobbledygook_db",
        "-e", "POSTGRES_PASSWORD=secret",
        "-p", "5433:5432",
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
                

def sql_query(query: QueryNoTemplate, params: Params | None = None) -> list[tuple[Any, ...]]:
    with psycopg.connect(db_connection_str) as conn:
        with conn.cursor() as cur:
            cur.execute(query, params)
            if cur.description is None:
                return []
            return cur.fetchall()