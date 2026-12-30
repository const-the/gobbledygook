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

import secrets
from util import verify_signature, sign, get_server_private_key, sql_query
from datetime import datetime, timedelta
from important_variables import auth_challenge_expiration_time_seconds, auth_challenge_nonce_length
import base64

from pydantic import StrictBytes
from src.security import current_token

class AuthApi(BaseAuthApi, BaseLoginApi, BaseRegisterApi, BaseLogoutApi):
    async def initiate_login(self, challenge_request: ChallengeRequest) -> Challenge:
        # checking parameters
        try:
            challenge_bytes = base64.b64decode(challenge_request.client_challenge, validate=True)
        except:
            raise HTTPException(status_code=400, detail="ur sending the wrong type it has to be base64 like what r u doing???")

        if len(challenge_bytes) != 32:
            raise HTTPException(status_code=400, detail="wrong length of challenge")

        # preparing response
        signature = sign(get_server_private_key(), challenge_bytes)
        signature_b64 = base64.b64encode(signature).decode("ascii")
        nonce = secrets.token_urlsafe(auth_challenge_nonce_length) # doesn't check if it is repeating but like what is the chance...
        current_time = datetime.now()
        expiration_time = current_time + timedelta(seconds=auth_challenge_expiration_time_seconds)
        
        sql_query(
            "INSERT INTO auth_challenges (uid, purpose, client_challenge, server_challenge, created_at, expires_at) VALUES (%s, %s, %s, %s, %s, %s)", 
            [challenge_request.uid, "login", challenge_request.client_challenge, nonce, current_time, expiration_time]
        )

        out: Challenge = Challenge(server_challenge_response=signature_b64, server_challenge=nonce)
        return out

    async def login(self, login_request: LoginRequest) -> Login:
        try:
            signature_bytes = base64.b64decode(login_request.client_login, validate=True)
        except:
            raise HTTPException(status_code=400, detail="ur sending the wrong type it has to be base64 like what r u doing???")

        # if (verify_signature())

        out: Login
        # return out
        raise HTTPException(status_code=501, detail="Not implemented")

    async def register_account(self, register_request: RegisterRequest) -> Challenge:
        # checking parameters
        try:
            challenge_bytes = base64.b64decode(register_request.client_challenge, validate=True)
        except:
            raise HTTPException(status_code=400, detail="ur sending the wrong type it has to be base64 like what r u doing???")

        if len(challenge_bytes) != 32:
            raise HTTPException(status_code=400, detail="wrong length of challenge")

        # check if user already exists
        user_query = sql_query(
            "SELECT uid, public_key FROM users WHERE uid = %s OR public_key = %s",
            [register_request.uid, register_request.public_key]
        )
        if len(user_query) > 0: raise HTTPException(status_code=400, detail="username or public key taken")

        # preparing response
        signature = sign(get_server_private_key(), challenge_bytes)
        signature_b64 = base64.b64encode(signature).decode("ascii")
        nonce = secrets.token_urlsafe(auth_challenge_nonce_length) # doesn't check if it is repeating but like what is the chance...
        current_time = datetime.now()
        expiration_time = current_time + timedelta(seconds=auth_challenge_expiration_time_seconds)

        sql_query(
            "INSERT INTO auth_challenges (uid, purpose, client_challenge, server_challenge, created_at, expires_at) VALUES (%s, %s, %s, %s, %s, %s)", 
            [register_request.uid, "register", register_request.client_challenge, nonce, current_time, expiration_time]
        )

        out: Challenge = Challenge(server_challenge_response=signature_b64, server_challenge=nonce)
        return out

        # raise HTTPException(status_code=501, detail="Not implemented")

    async def confirm_registration(self, login_request: LoginRequest) -> Login:
        raise HTTPException(status_code=501, detail="Not implemented")

    async def logout(self, logout_request: LogoutRequest) -> HtmlResponse:
        raise HTTPException(status_code=501, detail="Not implemented")
