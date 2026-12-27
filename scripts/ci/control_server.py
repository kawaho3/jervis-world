"""Start Chromium only after the ASGI lifespan and the socket are ready."""

import socket
import threading

import uvicorn


class ControlServer(uvicorn.Server):
    """Signal a completed startup or an early exit to the browser thread."""

    def __init__(self, config: uvicorn.Config):
        super().__init__(config)
        self._ready = threading.Event()

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await super().startup(sockets=sockets)
        if self.started:
            self._ready.set()

    def run(self, sockets: list[socket.socket] | None = None) -> None:
        try:
            super().run(sockets=sockets)
        finally:
            self._ready.set()

    def wait_until_ready(self) -> None:
        if not self._ready.wait(timeout=30):
            raise TimeoutError("Control API startup exceeded 30 seconds")
        if not self.started:
            raise RuntimeError("Control API exited during startup")
