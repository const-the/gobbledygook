from fastapi import HTTPException
from openapi_server.apis.auth_api_base import BaseAuthApi
from openapi_server.apis.login_api_base import BaseLoginApi
from openapi_server.apis.logout_api_base import BaseLogoutApi
from openapi_server.apis.register_api_base import BaseRegisterApi
from openapi_server.models.challenge import Challenge
from openapi_server.models.challenge_request import ChallengeRequest
from openapi_server.models.html_response import HtmlResponse
from openapi_server.models.login import Login
from openapi_server.models.login_request import LoginRequest
from openapi_server.models.logout_request import LogoutRequest
from openapi_server.models.register_request import RegisterRequest

from datetime import datetime, timedelta, timezone
from important_variables import (
    auth_challenge_expiration_time_seconds,
    auth_challenge_nonce_length,
    session_token_expire_hours,
    session_token_length,
)
from util import (
    b64_to_bytes,
    bytes_to_b64,
    cast_pem_b64_to_public_key,
    generate_random_b64,
    get_server_private_key,
    hash_bytes,
    sign,
    sql_query,
    to_ascii_str,
    verify_signature,
)


class AuthApi(BaseAuthApi, BaseLoginApi, BaseRegisterApi, BaseLogoutApi):
    async def initiate_login(self, challenge_request: ChallengeRequest) -> Challenge:
        uid_b64 = to_ascii_str(challenge_request.uid)
        client_challenge_b64 = to_ascii_str(challenge_request.client_challenge)

        try:
            client_challenge_bytes = b64_to_bytes(client_challenge_b64)
        except Exception:
            raise HTTPException(status_code=400, detail="ur sending the wrong type it has to be base64 like what r u doing???")

        if len(client_challenge_bytes) != 32:
            raise HTTPException(status_code=400, detail="wrong length of challenge")

        # sign the user_challenge and generate server_challenge
        server_signature_bytes = sign(get_server_private_key(), client_challenge_bytes)
        server_signature_b64 = bytes_to_b64(server_signature_bytes)
        server_challenge_b64 = generate_random_b64(auth_challenge_nonce_length)
        current_time = datetime.now(timezone.utc)
        expiration_time = current_time + timedelta(seconds=auth_challenge_expiration_time_seconds)

        await sql_query( # create an auth challenge for logging in
            "INSERT INTO auth_challenges (uid, purpose, client_challenge, server_challenge, created_at, expires_at) VALUES (%s, %s, %s, %s, %s, %s)",
            [uid_b64, "login", client_challenge_b64, server_challenge_b64, current_time, expiration_time],
        )

        out: Challenge = Challenge(
            server_challenge_response=server_signature_b64,
            server_challenge=server_challenge_b64,
        )
        return out

    async def login(self, login_request: LoginRequest) -> Login:
        uid_b64 = to_ascii_str(login_request.uid)

        try:
            client_signature_bytes = b64_to_bytes(login_request.client_login)
        except Exception:
            raise HTTPException(status_code=400, detail="ur sending the wrong type it has to be base64 like what r u doing???")

        current_time = datetime.now(timezone.utc)
        auth_challenge = await sql_query( # get auth challenge
            "SELECT server_challenge FROM auth_challenges WHERE uid = %s AND purpose = %s AND %s < expires_at AND consumed_at IS NULL ORDER BY created_at DESC LIMIT 1",
            [uid_b64, "login", current_time],
        )
        if len(auth_challenge) == 0: raise HTTPException(status_code=400, detail="no auth challenges found")

        user_public_key = await sql_query(
            "SELECT public_key FROM users WHERE uid = %s",
            [uid_b64],
        )
        if len(user_public_key) == 0: raise HTTPException(status_code=403, detail="user not found")

        # check the server challenge signature
        client_public_key_pem_b64: str = user_public_key[0][0]
        client_public_key = cast_pem_b64_to_public_key(client_public_key_pem_b64)
        server_challenge_b64: str = auth_challenge[0][0]
        server_challenge_bytes = b64_to_bytes(server_challenge_b64)
        if not verify_signature(client_public_key, client_signature_bytes, server_challenge_bytes): raise HTTPException(status_code=400, detail="wrong signature")

        await sql_query( # mark the challenge as already used
            "UPDATE auth_challenges SET consumed_at = %s WHERE uid = %s AND purpose = %s AND consumed_at IS NULL",
            [current_time, uid_b64, "login"],
        )


        # generate session
        session_token_b64 = generate_random_b64(session_token_length)
        session_token_hash_hex = hash_bytes(session_token_b64.encode("ascii"))
        expiration_time = current_time + timedelta(hours=session_token_expire_hours)

        await sql_query( # put the session into db
            "INSERT INTO sessions (uid, token_hash, created_at, expires_at) VALUES (%s, %s, %s, %s)",
            [uid_b64, session_token_hash_hex, current_time, expiration_time],
        )

        out = Login(token=session_token_b64)
        return out

    async def register_account(self, register_request: RegisterRequest) -> Challenge:
        uid_b64 = to_ascii_str(register_request.uid)
        client_challenge_b64 = to_ascii_str(register_request.client_challenge)
        client_public_key_pem_b64 = to_ascii_str(register_request.public_key)

        try:
            client_challenge_bytes = b64_to_bytes(client_challenge_b64)
        except Exception:
            raise HTTPException(status_code=400, detail="ur sending the wrong type it has to be base64 like what r u doing???")

        if len(client_challenge_bytes) != 32:
            raise HTTPException(status_code=400, detail="wrong length of challenge")

        try:
            cast_pem_b64_to_public_key(client_public_key_pem_b64)
        except Exception:
            raise HTTPException(status_code=400, detail="invalid public key")

        user_query = await sql_query(
            "SELECT uid, public_key FROM users WHERE uid = %s OR public_key = %s",
            [uid_b64, client_public_key_pem_b64],
        )
        if len(user_query) > 0: raise HTTPException(status_code=400, detail="username or public key taken")

        # sign the user_challenge and generate server_challenge
        server_signature_bytes = sign(get_server_private_key(), client_challenge_bytes)
        server_signature_b64 = bytes_to_b64(server_signature_bytes)
        server_challenge_b64 = generate_random_b64(auth_challenge_nonce_length)
        current_time = datetime.now(timezone.utc)
        expiration_time = current_time + timedelta(seconds=auth_challenge_expiration_time_seconds)

        await sql_query( # create an auth challenge for registering
            "INSERT INTO auth_challenges (uid, purpose, client_challenge, server_challenge, public_key, created_at, expires_at) VALUES (%s, %s, %s, %s, %s, %s, %s)",
            [uid_b64, "register", client_challenge_b64, server_challenge_b64, client_public_key_pem_b64, current_time, expiration_time],
        )

        out: Challenge = Challenge(
            server_challenge_response=server_signature_b64,
            server_challenge=server_challenge_b64,
        )
        return out

    async def confirm_registration(self, login_request: LoginRequest) -> Login:
        uid_b64 = to_ascii_str(login_request.uid)

        try:
            client_signature_bytes = b64_to_bytes(login_request.client_login)
        except Exception:
            raise HTTPException(status_code=400, detail="ur sending the wrong type it has to be base64 like what r u doing???")

        current_time = datetime.now(timezone.utc)
        auth_challenge = await sql_query( # get auth challenge
            "SELECT server_challenge, public_key FROM auth_challenges WHERE uid = %s AND purpose = %s AND %s < expires_at AND consumed_at IS NULL ORDER BY created_at DESC LIMIT 1",
            [uid_b64, "register", current_time],
        )
        if len(auth_challenge) == 0: raise HTTPException(status_code=400, detail="no auth challenges found")


        # check the server challenge signature
        server_challenge_b64: str = auth_challenge[0][0]
        client_public_key_pem_b64: str = auth_challenge[0][1]
        client_public_key = cast_pem_b64_to_public_key(client_public_key_pem_b64)
        server_challenge_bytes = b64_to_bytes(server_challenge_b64)
        if not verify_signature(client_public_key, client_signature_bytes, server_challenge_bytes): raise HTTPException(status_code=400, detail="wrong signature")

        await sql_query( # create a user
            "INSERT INTO users (uid, public_key, created_at) VALUES (%s, %s, %s)",
            [uid_b64, client_public_key_pem_b64, current_time],
        )

        await sql_query( # mark the challenge as already used
            "UPDATE auth_challenges SET consumed_at = %s WHERE uid = %s AND purpose = %s AND consumed_at IS NULL",
            [current_time, uid_b64, "register"],
        )


        # generate session
        session_token_b64 = generate_random_b64(session_token_length)
        session_token_hash_hex = hash_bytes(session_token_b64.encode("ascii"))
        expiration_time = current_time + timedelta(hours=session_token_expire_hours)

        await sql_query( # put the session into db
            "INSERT INTO sessions (uid, token_hash, created_at, expires_at) VALUES (%s, %s, %s, %s)",
            [uid_b64, session_token_hash_hex, current_time, expiration_time],
        )

        out = Login(token=session_token_b64)
        return out

    async def logout(self, logout_request: LogoutRequest) -> HtmlResponse:
        raise HTTPException(status_code=501, detail="Not implemented")
