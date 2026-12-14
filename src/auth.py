from fastapi import HTTPException
from openapi_server.apis.auth_api_base import BaseAuthApi
from openapi_server.apis.login_api_base import BaseLoginApi
from openapi_server.models.challenge import Challenge
from openapi_server.models.challenge_request import ChallengeRequest
from openapi_server.models.login import Login
from openapi_server.models.login_request import LoginRequest

import secrets
from util import verify_signature, sign, get_server_private_key

from pydantic import StrictBytes


class AuthApi(BaseAuthApi, BaseLoginApi):
    async def initiate_login(self, challenge_request: ChallengeRequest) -> Challenge:
        signature: StrictBytes = sign(get_server_private_key(), challenge_request.client_challenge)
        nonce = secrets.token_urlsafe(64) # doesn't check if it is repeating but like what is the chance...
        # nonce has to be saved into a database so that login endpoint will be able to check signature or they can just send it back with signature but it seems unsafe to trust the client that they're sending the correct one so idk
        
        out: Challenge = Challenge(server_challenge_response=signature, server_challenge=nonce)
        return out
        # raise HTTPException(status_code=501, detail="Not implemented")

    async def login(self, login_request: LoginRequest) -> Login:
        raise HTTPException(status_code=501, detail="Not implemented")
