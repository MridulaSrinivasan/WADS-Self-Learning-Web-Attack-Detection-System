"""Short-lived behavioral tracking backed by Redis with safe fallback."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from .features import NormalizedRequestFeatures


class RedisLike(Protocol):
    """Subset of async Redis commands used by behavioral tracking."""

    async def zadd(self, name: str, mapping: dict[str, float]) -> Any: ...

    async def zremrangebyscore(self, name: str, min: float, max: float) -> Any: ...

    async def zcard(self, name: str) -> int: ...

    async def sadd(self, name: str, *values: str) -> Any: ...

    async def scard(self, name: str) -> int: ...

    async def incr(self, name: str) -> int: ...

    async def expire(self, name: str, time: int) -> Any: ...

    async def get(self, name: str) -> Any: ...

    async def set(self, name: str, value: Any, ex: int | None = None) -> Any: ...

    async def lpush(self, name: str, *values: str) -> Any: ...

    async def ltrim(self, name: str, start: int, end: int) -> Any: ...

    async def lrange(self, name: str, start: int, end: int) -> list[Any]: ...


@dataclass(frozen=True)
class BehaviorSnapshot:
    """Short-lived behavior metrics for a session/entity."""

    request_rate: float = 0.0
    auth_failure_count: int = 0
    endpoint_diversity: int = 0
    status_4xx_count: int = 0
    user_agent_change_count: int = 0
    payload_size_change_count: int = 0
    sensitive_sequence_count: int = 0
    redis_available: bool = True

    @property
    def anomaly_score(self) -> float:
        """Explainable 0-100 behavior anomaly score."""
        score = 0.0
        score += min(self.request_rate / 60.0, 1.0) * 25.0
        score += min(self.auth_failure_count / 10.0, 1.0) * 20.0
        score += min(self.endpoint_diversity / 20.0, 1.0) * 20.0
        score += min(self.status_4xx_count / 20.0, 1.0) * 15.0
        score += min(self.user_agent_change_count / 5.0, 1.0) * 10.0
        score += min(self.payload_size_change_count / 5.0, 1.0) * 5.0
        score += min(self.sensitive_sequence_count / 5.0, 1.0) * 5.0
        return min(score, 100.0)


class BehaviorTracker:
    """Track short-lived behavioral windows in Redis."""

    def __init__(self, redis: RedisLike | None, window_seconds: int = 300):
        self.redis = redis
        self.window_seconds = window_seconds

    async def update(self, features: NormalizedRequestFeatures, now: float) -> BehaviorSnapshot:
        """Update Redis counters and return a behavior snapshot.

        Redis failures intentionally return a safe fallback instead of raising.
        """
        if self.redis is None:
            return BehaviorSnapshot(redis_available=False)

        try:
            prefix = f"behavior:{features.session_fingerprint}"
            burst_key = f"{prefix}:requests"
            endpoints_key = f"{prefix}:endpoints"
            status_key = f"{prefix}:status4xx"
            auth_key = f"{prefix}:authfail"
            ua_key = f"{prefix}:ua"
            ua_changes_key = f"{prefix}:ua_changes"
            payload_key = f"{prefix}:payload_size"
            payload_changes_key = f"{prefix}:payload_changes"
            sequence_key = f"{prefix}:sequence"

            await self.redis.zremrangebyscore(burst_key, 0, now - self.window_seconds)
            await self.redis.expire(burst_key, self.window_seconds)
            if not features.is_static_asset:
                await self.redis.zadd(burst_key, {f"{features.request_id}:{now}": now})
            request_count = await self.redis.zcard(burst_key)

            if not features.is_static_asset:
                await self.redis.sadd(endpoints_key, features.normalized_path)
            await self.redis.expire(endpoints_key, self.window_seconds)
            endpoint_diversity = await self.redis.scard(endpoints_key)

            status_4xx_count = await self._increment_when(
                status_key, not features.is_static_asset and 400 <= features.response_status < 500
            )
            auth_failure_count = await self._increment_when(
                auth_key, not features.is_static_asset and features.response_status in (401, 403)
            )

            previous_ua = await self.redis.get(ua_key)
            user_agent_change_count = await self._increment_when(
                ua_changes_key,
                previous_ua is not None
                and self._decode(previous_ua) != features.user_agent_fingerprint,
            )
            await self.redis.set(ua_key, features.user_agent_fingerprint, ex=self.window_seconds)

            previous_size = await self.redis.get(payload_key)
            payload_size_change_count = await self._increment_when(
                payload_changes_key,
                previous_size is not None
                and abs(int(self._decode(previous_size)) - features.body_size) > 8192,
            )
            await self.redis.set(payload_key, str(features.body_size), ex=self.window_seconds)

            if not features.is_static_asset:
                await self.redis.lpush(sequence_key, features.normalized_path)
            await self.redis.ltrim(sequence_key, 0, 9)
            await self.redis.expire(sequence_key, self.window_seconds)
            recent = [self._decode(value) for value in await self.redis.lrange(sequence_key, 0, 9)]
            sensitive_sequence_count = sum(
                1
                for endpoint in recent
                if any(marker in endpoint for marker in ("/admin", "/.env", "/config", "/backup"))
            )

            return BehaviorSnapshot(
                request_rate=float(request_count) * (60.0 / self.window_seconds),
                auth_failure_count=auth_failure_count,
                endpoint_diversity=endpoint_diversity,
                status_4xx_count=status_4xx_count,
                user_agent_change_count=user_agent_change_count,
                payload_size_change_count=payload_size_change_count,
                sensitive_sequence_count=sensitive_sequence_count,
                redis_available=True,
            )
        except Exception:
            return BehaviorSnapshot(redis_available=False)

    async def _increment_when(self, key: str, condition: bool) -> int:
        if not condition or self.redis is None:
            return 0
        value = await self.redis.incr(key)
        await self.redis.expire(key, self.window_seconds)
        return int(value)

    def _decode(self, value: Any) -> str:
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        return str(value)
