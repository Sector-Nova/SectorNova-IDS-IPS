"""Administrator-only user management."""
import sqlite3
from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.api.auth import admin_user
from backend.app.core.security import hash_password
from backend.app.db.database import add_user, delete_user, list_users
from backend.app.db.schemas import UserCreate

router = APIRouter(prefix="/api/admin/users", tags=["users"])


@router.get("")
def users(_: dict = Depends(admin_user)) -> list[dict]:
    return list_users()


@router.post("", status_code=status.HTTP_201_CREATED)
def create_user(payload: UserCreate, _: dict = Depends(admin_user)) -> dict:
    try:
        user_id = add_user(payload.username, hash_password(payload.password), payload.role)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Username already exists") from exc
    return {"id": user_id, "username": payload.username, "role": payload.role}


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_user(user_id: int, admin: dict = Depends(admin_user)) -> None:
    users_found = list_users()
    target = next((user for user in users_found if user["id"] == user_id), None)
    if target and target["username"] == admin["username"]:
        raise HTTPException(status_code=400, detail="You cannot delete your own account")
    if not delete_user(user_id):
        raise HTTPException(status_code=404, detail="User not found")
