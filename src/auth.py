from fastapi import HTTPException
from openapi_server.apis.auth_api_base import BaseAuthApi
from openapi_server.apis.login_api_base import BaseLoginApi
from openapi_server.models.challenge import Challenge
from openapi_server.models.challenge_request import ChallengeRequest
from openapi_server.models.login import Login
from openapi_server.models.login_request import LoginRequest


class AuthApi(BaseAuthApi, BaseLoginApi):
    async def initiate_login(self, challenge_request: ChallengeRequest) -> Challenge:
        raise HTTPException(status_code=501, detail="Not implemented")

    async def login(self, login_request: LoginRequest) -> Login:
        raise HTTPException(status_code=501, detail="Not implemented")
