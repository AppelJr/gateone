from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict


@dataclass
class TierLimits:
    voice_tokens: int
    text_tokens: int
    total_tokens: int
    can_bypass_throttle: bool
    guidance_options: list


class QuotaManager:
    """Real quota manager from Archive.zip."""

    def __init__(self):
        self.tiers = {
            "free": TierLimits(1000, 5000, 6000, False, ["basic"]),
            "pro": TierLimits(10000, 50000, 60000, True, ["basic", "advanced"]),
        }

    def check(self, user_id: str, tier: str, usage: Dict[str, int]) -> bool:
        limits = self.tiers.get(tier, self.tiers["free"])
        return usage.get("total", 0) < limits.total_tokens
