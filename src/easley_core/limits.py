"""Bounded token buckets for HTTP ingress and account actions."""

from collections import OrderedDict
from collections.abc import Callable
from hashlib import sha256
from ipaddress import ip_address
from threading import Lock
from time import monotonic

from fastapi import Request

from .config import Config


class RateLimit:
    def __init__(
        self,
        burst: int,
        refill_seconds: float,
        *,
        idle: float | None = None,
        clock: Callable[[], float] = monotonic,
    ) -> None:
        self._burst = max(1, burst)
        self._rate = burst / refill_seconds
        self._idle = refill_seconds if idle is None else idle
        self._clock = clock
        self._keys: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = Lock()

    def allow(self, key: str) -> bool:
        moment = self._clock()
        with self._lock:
            tokens, last = self._keys.pop(key, (self._burst, moment))
            age = moment - last
            remaining = (
                self._burst if age >= self._idle else min(self._burst, tokens + age * self._rate)
            )
            accepted = remaining >= 1
            self._keys[key] = (remaining - int(accepted), moment)
            if len(self._keys) > 4096:
                self._keys.popitem(last=False)
            return accepted


def client_ip(request: Request, config: Config) -> str:
    peer = request.client.host if request.client is not None else ""
    try:
        if config.behind_proxy and ip_address(peer).is_loopback:
            reported = request.headers.getlist("CF-Connecting-IP")
            if len(reported) == 1:
                return str(ip_address(reported[0].strip()))
    except ValueError:
        pass
    return peer


def password_bucket(email: str) -> str:
    digest = sha256(email.strip().lower().encode()).digest()
    return str(int.from_bytes(digest[:2], "big") >> 4)
