"""Async HTTP foundation with bounded concurrency and adaptive token-bucket pacing.

This module is opt-in and uses httpx (pure-Python package) when installed.
It deliberately does not discover or expand target scope.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit


class AsyncDependencyError(RuntimeError):
    pass


class TokenBucket:
    """Async token bucket; 429/503 responses reduce the refill rate."""

    def __init__(self, rate: float = 2.0, capacity: float = 2.0,
                 min_rate: float = 0.2, max_rate: float = 10.0) -> None:
        if rate <= 0 or capacity < 1 or min_rate <= 0 or max_rate < min_rate:
            raise ValueError("Invalid token-bucket limits")
        self.rate = min(rate, max_rate)
        self.capacity = capacity
        self.min_rate = min_rate
        self.max_rate = max_rate
        self.tokens = capacity
        self.updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        while True:
            async with self._lock:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                delay = (1 - self.tokens) / self.rate
            await asyncio.sleep(delay)

    async def throttle(self, status_code: int) -> None:
        if status_code not in (429, 503):
            return
        async with self._lock:
            self.rate = max(self.min_rate, self.rate * 0.5)
            self.tokens = min(self.tokens, 1.0)

    async def recover(self) -> None:
        async with self._lock:
            self.rate = min(self.max_rate, self.rate * 1.1)


@dataclass
class AsyncResponse:
    status_code: int
    url: str
    headers: dict[str, str]
    text: str
    elapsed_seconds: float
    truncated: bool = False


class AsyncHttpClient:
    """Small bounded HTTP client; safe defaults and no automatic retries."""

    def __init__(self, rate: float = 2.0, concurrency: int = 4,
                 timeout: float = 8.0, max_response_bytes: int = 1_000_000,
                 user_agent: str = "CodyEgy/4.3 (authorized defensive assessment)") -> None:
        if concurrency < 1 or concurrency > 20:
            raise ValueError("Concurrency must be between 1 and 20")
        if max_response_bytes < 1:
            raise ValueError("max_response_bytes must be positive")
        self.bucket = TokenBucket(rate=rate, capacity=max(1, concurrency))
        self.concurrency = concurrency
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.user_agent = user_agent
        self._semaphore = asyncio.Semaphore(concurrency)
        self._client: Any = None

    async def __aenter__(self):
        try:
            import httpx
        except ImportError as exc:
            raise AsyncDependencyError("Install async support with: pip install 'codyegy[assessment]'") from exc
        self._client = httpx.AsyncClient(
            timeout=self.timeout,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=self.concurrency, max_keepalive_connections=self.concurrency),
            headers={"User-Agent": self.user_agent, "Accept": "*/*"},
        )
        return self

    async def __aexit__(self, exc_type, exc, tb):
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def get(self, url: str, headers: dict[str, str] | None = None) -> AsyncResponse:
        if self._client is None:
            raise RuntimeError("Use AsyncHttpClient as an async context manager")
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Only credential-free HTTP(S) URLs are accepted")
        async with self._semaphore:
            await self.bucket.acquire()
            started = time.monotonic()
            async with self._client.stream("GET", url, headers=headers) as response:
                chunks = []
                size = 0
                truncated = False
                async for chunk in response.aiter_bytes():
                    remaining = self.max_response_bytes - size
                    if remaining <= 0:
                        truncated = True
                        break
                    chunks.append(chunk[:remaining])
                    size += min(len(chunk), remaining)
                    if len(chunk) > remaining:
                        truncated = True
                        break
                await self.bucket.throttle(response.status_code)
                if response.status_code < 400:
                    await self.bucket.recover()
                body = b"".join(chunks)
                return AsyncResponse(
                    status_code=response.status_code,
                    url=str(response.url),
                    headers=dict(response.headers),
                    text=body.decode(response.encoding or "utf-8", "replace"),
                    elapsed_seconds=round(time.monotonic() - started, 4),
                    truncated=truncated,
                )
