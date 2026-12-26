"""Lightweight public model descriptions."""
from dataclasses import dataclass


@dataclass(frozen=True)
class User:
    id: int
    username: str
    role: str
    created_at: str
