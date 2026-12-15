from typing import Union

from fastapi import HTTPException
from openapi_server.apis.user_api_base import BaseUserApi
from openapi_server.models.get_user_groupchats_response import GetUserGroupchatsResponse
from openapi_server.models.get_user_response import GetUserResponse
from openapi_server.models.groupchat import Groupchat
from pydantic import StrictBytes, StrictStr

from src.security import current_token


class UserApi(BaseUserApi):
    async def get_user(self, user_id: Union[StrictBytes, StrictStr]) -> GetUserResponse:
        raise HTTPException(status_code=501, detail="Not implemented")

    async def get_user_groupchats(
        self, user_id: Union[StrictBytes, StrictStr]
    ) -> GetUserGroupchatsResponse:
        raise HTTPException(status_code=501, detail="Not implemented")
