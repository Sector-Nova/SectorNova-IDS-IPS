"""Request and response models."""
from pydantic import BaseModel, Field, field_validator

from backend.app.core.security import validate_password_strength


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=72)
    totp_code: str | None = Field(default=None, pattern=r"^\d{6}$")

    @field_validator("password")
    @classmethod
    def password_fits_bcrypt(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password must be no more than 72 UTF-8 bytes.")
        return value


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=72)
    role: str = Field(pattern=r"^(admin|analyst)$")

    @field_validator("password")
    @classmethod
    def password_fits_bcrypt(cls, value: str) -> str:
        return validate_password_strength(value)


class BlockRequest(BaseModel):
    ip: str = Field(min_length=3, max_length=45)
    reason: str = Field(min_length=1, max_length=250)


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=72)
    new_password: str = Field(min_length=12, max_length=72)

    @field_validator("new_password")
    @classmethod
    def new_password_fits_bcrypt(cls, value: str) -> str:
        return validate_password_strength(value)
