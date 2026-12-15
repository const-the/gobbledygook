from typing import Optional, Union

from fastapi import HTTPException
from openapi_server.apis.gc_api_base import BaseGcApi
from openapi_server.models.get_groupchat_messages_response import GetGroupchatMessagesResponse
from openapi_server.models.get_groupchat_response import GetGroupchatResponse
from openapi_server.models.get_user_groupchats_response import GetUserGroupchatsResponse
from openapi_server.models.groupchat import Groupchat
from openapi_server.models.make_groupchat_request import MakeGroupchatRequest
from openapi_server.models.message_key import MessageKey
from openapi_server.models.server_message import ServerMessage
from pydantic import StrictBytes, StrictStr

from src.security import current_token


class GcApi(BaseGcApi):
    async def make_groupchat(
        self, make_groupchat_request: MakeGroupchatRequest
    ) -> GetUserGroupchatsResponse:
        raise HTTPException(status_code=501, detail="Not implemented")

    async def get_groupchat(
        self, groupchat_id: Union[StrictBytes, StrictStr]
    ) -> GetGroupchatResponse:
        raise HTTPException(status_code=501, detail="Not implemented")

    async def get_groupchat_messages(
        self,
        groupchat_id: Union[StrictBytes, StrictStr],
        last_seen_id: Optional[Union[StrictBytes, StrictStr]] = None,
    ) -> GetGroupchatMessagesResponse:
        raise HTTPException(status_code=501, detail="Not implemented")
