"""Shared provider transport: timeouts, retries, rate limits, and health."""

from __future__ import annotations

import threading
import time
from contextvars import ContextVar
from dataclasses import dataclass, field

QUERY_REASON: ContextVar[str] = ContextVar("shixpeer_query_reason", default="unspecified")

import httpx


class ProviderRateLimit(Exception):
    def __init__(self, retry_after: float, *, daily_quota: bool = False, budget_exhausted: bool = False):
        super().__init__("provider rate limited")
        self.retry_after = retry_after
        self.daily_quota = daily_quota
        self.budget_exhausted = budget_exhausted


class ProviderRejected(Exception):
    """Deterministic client error. Do not retry."""


class ProviderUnavailable(Exception):
    pass


@dataclass
class ProviderHealth:
    state: str = "unknown"
    last_success_at: float | None = None
    last_error: str | None = None
    requests: int = 0
    queries_by_reason: dict = field(default_factory=dict)
    rate_limits: int = 0
    consecutive_failures: int = 0
    limited_until: float = 0


@dataclass
class ProviderGate:
    name: str
    rps: float
    burst: int
    timeout: float
    max_inflight: int
    health: ProviderHealth = field(default_factory=ProviderHealth)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _tokens: float = 0
    _updated: float = field(default_factory=time.monotonic)
    _inflight: int = 0
    _daily_quota: bool = False

    def __post_init__(self) -> None:
        self._tokens = float(self.burst)

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "provider": self.name,
                "state": self.health.state,
                "lastSuccessAt": self.health.last_success_at,
                "lastError": self.health.last_error,
                "requests": self.health.requests,
                "rateLimits": self.health.rate_limits,
                "consecutiveFailures": self.health.consecutive_failures,
            }

    def _acquire(self) -> None:
        while True:
            sleep_for = 0.0
            with self._lock:
                now = time.monotonic()
                if self.health.limited_until > now:
                    raise ProviderRateLimit(self.health.limited_until - now, daily_quota=self._daily_quota)
                elapsed = now - self._updated
                self._updated = now
                self._tokens = min(float(self.burst), self._tokens + elapsed * self.rps)
                if self._inflight >= self.max_inflight:
                    sleep_for = 0.05
                elif self._tokens >= 1:
                    self._tokens -= 1
                    self._inflight += 1
                    return
                else:
                    sleep_for = max(0.05, (1 - self._tokens) / max(self.rps, 0.1))
            time.sleep(min(sleep_for, 1))

    def _release(self) -> None:
        with self._lock:
            self._inflight = max(0, self._inflight - 1)

    def request(self, method: str, url: str, *, headers: dict | None = None, json: dict | None = None, client: httpx.Client | None = None, retry_transport: bool = True) -> httpx.Response:
        owns_client = client is None
        http = client or httpx.Client(timeout=self.timeout)
        reason = QUERY_REASON.get()
        from app.tron_keys import pool_for, reset_wait
        pool = pool_for(url)
        primary = next((str(v).strip() for k, v in (headers or {}).items() if k.lower() == "tron-pro-api-key"), "")
        excluded = set()
        budget_limited = False
        self.health.queries_by_reason[reason] = self.health.queries_by_reason.get(reason, 0) + 1
        try:
            attempt = 0
            while True:
                attempt += 1
                if pool is not None:
                    from app.tron_costs import credits
                    cost = credits(url)
                    foreground = reason in {"client-rpc", "targeted"}
                    try:
                        selected = pool.select(primary, excluded, cost=cost, foreground=foreground)
                    except ProviderRateLimit as error:
                        if budget_limited:
                            raise ProviderRateLimit(300, budget_exhausted=True) from error
                        raise
                    headers = {k: v for k, v in (headers or {}).items() if k.lower() != "tron-pro-api-key"}
                    headers["TRON-PRO-API-KEY"] = selected
                    # Per-key persisted cooldown replaces the old process-wide
                    # daily cooldown, which would also block the reserve key.
                    with self._lock:
                        self.health.limited_until = 0
                self._acquire()
                if pool is not None:
                    try:
                        # Wait before charging: an abandoned queue permit is
                        # not an HTTP attempt and must not consume daily credits.
                        pool.pace(selected, cost)
                        if not pool.spend(selected, primary, cost, foreground):
                            budget_limited = True
                            excluded.add(selected)
                            if len(excluded) >= len(pool.keys(primary)):
                                raise ProviderRateLimit(300, budget_exhausted=True)
                            self._release()
                            continue
                    except ProviderRateLimit:
                        self._release()
                        excluded.add(selected)
                        if len(excluded) < len(pool.keys(primary)): continue
                        raise
                    except BaseException:
                        self._release()
                        raise
                try:
                    response = http.request(method, url, headers=headers, json=json)
                except (httpx.TimeoutException, httpx.TransportError) as error:
                    from app.provider_audit import record
                    record(self.name, method, url, headers, "transport_error", reason)
                    self._release()
                    self._failure(str(error)[:180])
                    if attempt >= (3 if retry_transport else 1):
                        raise ProviderUnavailable(str(error)[:180]) from error
                    time.sleep(min(2 ** attempt, 4))
                    continue
                self._release()
                from app.provider_audit import record
                record(self.name, method, url, headers, response.status_code, reason)
                try:
                    body = response.json() if response.status_code in {403,429} else {}
                    detail = str(body.get("Error", body.get("error", body.get("message", "")))).lower() if isinstance(body, dict) else ""
                except ValueError:
                    detail = ""
                daily = any(token in detail for token in ("daily usage", "daily quota", "daily request", "daily credit"))
                if response.status_code == 429 or (response.status_code == 403 and daily):
                    retry_after = _retry_after(response)
                    if not daily:
                        import re
                        match = re.search(r'(?:suspend(?:ed)?|block(?:ed)?|retry|wait)[^0-9]{0,24}(\d+)\s*(?:s|second)', detail)
                        if match: retry_after = max(retry_after, min(300, int(match.group(1))))
                    import logging, re
                    from app.logging import log
                    safe_detail = detail
                    if pool is not None:
                        for secret in pool.keys(primary): safe_detail = safe_detail.replace(secret.lower(), '[key]')
                    hint = re.search(r'(?:frequency|limit|rate)[^0-9]{0,20}(\d+)', safe_detail)
                    quota_hint = re.search(r'daily (?:usage|quota|credits?)[^0-9]{0,40}([0-9][0-9,_]{0,20})', safe_detail)
                    log(logging.getLogger(__name__), logging.WARNING, "TronGrid quota limited",
                        dailyQuota=daily, limitHint=int(hint.group(1)) if hint else None,
                        creditUnits='credit' in safe_detail, retrySeconds=retry_after, reason=reason,
                        reportedDailyLimit=int(quota_hint.group(1).replace(',','').replace('_','')) if daily and quota_hint else None)
                    # A daily quota cannot recover after the ordinary seconds-long
                    # frequency cooldown. Probe periodically, without guessing reset time.
                    if daily:
                        retry_after = reset_wait(response) if pool is not None else max(retry_after, 1800)
                    if pool is not None:
                        pool.block(selected, retry_after, daily_quota=daily)
                        excluded.add(selected)
                        # Retrying only changes the provider credential. The
                        # request body remains identical; rejected 429s did not execute.
                        if len(excluded) < len(pool.keys(primary)):
                            continue
                    self._limited(retry_after, daily_quota=daily)
                    raise ProviderRateLimit(retry_after, daily_quota=daily)
                if 400 <= response.status_code < 500:
                    self._failure(f"http {response.status_code}")
                    raise ProviderRejected(f"http {response.status_code}")
                if response.status_code >= 500:
                    self._failure(f"http {response.status_code}")
                    if attempt >= 3:
                        raise ProviderUnavailable(f"http {response.status_code}")
                    time.sleep(min(2 ** attempt, 4))
                    continue
                self._success()
                return response
        finally:
            if owns_client:
                http.close()

    def _success(self) -> None:
        with self._lock:
            self.health.state = "up"
            self.health.last_success_at = time.time()
            self.health.last_error = None
            self.health.requests += 1
            self.health.consecutive_failures = 0

    def _failure(self, message: str) -> None:
        with self._lock:
            self.health.state = "down"
            self.health.last_error = message
            self.health.requests += 1
            self.health.consecutive_failures += 1

    def _limited(self, retry_after: float, *, daily_quota: bool = False) -> None:
        with self._lock:
            self._daily_quota = daily_quota
            self.health.state = "limited"
            self.health.rate_limits += 1
            self.health.requests += 1
            self.health.last_error = "429"
            self.health.limited_until = time.monotonic() + retry_after


def _retry_after(response: httpx.Response) -> float:
    raw = response.headers.get("Retry-After") or response.headers.get("retry-after")
    if raw:
        try:
            return max(1.0, min(float(raw), 60.0))
        except ValueError:
            pass
    return 5.0
