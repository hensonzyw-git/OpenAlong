"""Explicit local deployment configuration; no development admin credential."""

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    data_root: Path
    admin_token: str = field(repr=False)
    rate_limit_per_minute: int = 60

    def __post_init__(self):
        object.__setattr__(self, "data_root", Path(self.data_root))
        if (
            not isinstance(self.admin_token, str)
            or not 32 <= len(self.admin_token) <= 512
            or any(not 33 <= ord(char) <= 126 for char in self.admin_token)
        ):
            raise ValueError(
                "POP_ADMIN_TOKEN must contain 32..512 visible ASCII characters"
            )
        if (
            isinstance(self.rate_limit_per_minute, bool)
            or not isinstance(self.rate_limit_per_minute, int)
            or not 1 <= self.rate_limit_per_minute <= 100000
        ):
            raise ValueError("rate_limit_per_minute must be between 1 and 100000")

    @classmethod
    def from_env(cls, data_root: Path, *, rate_limit_per_minute: int = 60):
        return cls(
            data_root=data_root,
            admin_token=os.environ.get("POP_ADMIN_TOKEN", ""),
            rate_limit_per_minute=rate_limit_per_minute,
        )
