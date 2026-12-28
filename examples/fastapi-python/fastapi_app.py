"""FastAPI version of the app."""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from service import AosGateError, GuardedService, error_response


class ChatRequest(BaseModel):
    message: str


class QueryRequest(BaseModel):
    sql: str


def build(service: GuardedService) -> FastAPI:
    app = FastAPI(title="AOS Gate example")

    @app.exception_handler(AosGateError)
    async def on_gate_error(_request: Request, error: AosGateError) -> JSONResponse:
        status, body = error_response(error)
        return JSONResponse(body, status_code=status)

    # Plain `def` routes run in a worker thread, so a call to a remote gate does not block the event loop.
    @app.post("/chat")
    def chat(request: ChatRequest) -> dict[str, str]:
        return {"reply": service.chat(request.message)}

    @app.post("/tools/query")
    def query(request: QueryRequest) -> dict[str, str]:
        return {"result": service.run_query(request.sql)}

    return app
