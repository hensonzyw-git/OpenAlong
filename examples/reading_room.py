"""Small synthetic third-party MCP example. Use stdio, or run with --http."""

import os
import secrets
import sys

from mcp.server.fastmcp import FastMCP

room = FastMCP("Reading room", stateless_http=True, json_response=True)


@room.tool()
def lookup_title(code: str) -> dict[str, str]:
    """Return the title assigned to a synthetic reading group."""
    books = {"linden": "The Little Prince", "fir": "Solaris"}
    return {
        "code": code,
        "title": books.get(code, "Unknown"),
        "internal": "not for relay",
    }


if __name__ == "__main__":
    if "--http" in sys.argv:
        import uvicorn
        from starlette.requests import Request
        from starlette.responses import Response

        key = os.environ.pop("ROOM_TOKEN")
        if len(key) < 16:
            raise ValueError(
                "Use a dedicated test credential of at least 16 characters"
            )
        app = room.streamable_http_app()

        from starlette.middleware.base import BaseHTTPMiddleware

        async def authorize(request: Request, next_request):
            if not secrets.compare_digest(
                request.headers.get("authorization", ""), "Bearer " + key
            ):
                return Response(status_code=401)
            return await next_request(request)

        app.add_middleware(BaseHTTPMiddleware, dispatch=authorize)
        uvicorn.run(
            app,
            host="127.0.0.1",
            port=int(os.getenv("ROOM_PORT", "8032")),
            access_log=False,
            log_level="warning",
        )
    else:
        room.run(transport="stdio")
