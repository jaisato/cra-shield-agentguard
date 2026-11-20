"""Thread-safe daily request quota guard protecting sandbox & free-tier LLM budgets."""

from __future__ import annotations

import threading
from collections.abc import Callable
from datetime import UTC, date, datetime

from target_agent.domain.exceptions import DailyQuotaExceededError


class InMemoryDailyQuotaAdapter:
    """Enforces a hard daily request cap per UTC calendar day."""

    def __init__(
        self,
        daily_cap: int = 200,
        today_fn: Callable[[], date] | None = None,
    ) -> None:
        if daily_cap < 1:
            raise ValueError("daily_cap must be >= 1")
        self._daily_cap = daily_cap
        self._today_fn = today_fn or (lambda: datetime.now(UTC).date())
        self._lock = threading.Lock()
        self._current_day = self._today_fn()
        self._used = 0

    def _roll_if_needed(self) -> None:
        today = self._today_fn()
        if today != self._current_day:
            self._current_day = today
            self._used = 0

    def consume_or_raise(self) -> int:
        with self._lock:
            self._roll_if_needed()
            if self._used >= self._daily_cap:
                raise DailyQuotaExceededError(
                    f"Daily request cap of {self._daily_cap} reached; resets at 00:00 UTC"
                )
            self._used += 1
            return self._daily_cap - self._used

    def remaining(self) -> int:
        with self._lock:
            self._roll_if_needed()
            return max(0, self._daily_cap - self._used)
