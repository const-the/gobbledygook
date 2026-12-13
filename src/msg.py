from typing import Union

from fastapi import HTTPException
from openapi_server.apis.msg_api_base import BaseMsgApi
from openapi_server.models.html_response import HtmlResponse
from openapi_server.models.server_message import ServerMessage
from pydantic import StrictBytes, StrictStr

from src.security import current_token


class MsgApi(BaseMsgApi):
    async def send_message(
        self,
        groupchat_id: Union[StrictBytes, StrictStr],
        server_message: ServerMessage,
    ) -> HtmlResponse:
        raise HTTPException(status_code=501, detail="Not implemented")
