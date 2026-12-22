from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import BaseModel, ConfigDict, StringConstraints

from app.core.accounts import (
    USERNAME_PATTERN,
    LastAdminError,
    Role,
    UserExistsError,
    UserLimitError,
    UserNotFoundError,
    UserRecord,
    accounts,
)
from app.core.config import MAX_PASSWORD_LENGTH, settings
from app.core.passwords import validate_password_policy
from app.core.security import (
    Principal,
    audit,
    client_ip,
    current_principal,
    enforce_rate_limit,
    ip_failures,
    require_role,
    user_failures,
)

auth_router = APIRouter(prefix="/api/auth", tags=["Auth"], dependencies=[Depends(enforce_rate_limit)])
users_router = APIRouter(prefix="/api/users", tags=["Users"], dependencies=[Depends(enforce_rate_limit)])

Password = Annotated[str, StringConstraints(min_length=1, max_length=MAX_PASSWORD_LENGTH)]
LoginName = Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, min_length=1, max_length=64)]
Username = Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, pattern=USERNAME_PATTERN)]
UsernamePath = Annotated[str, Path(pattern=USERNAME_PATTERN)]


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: LoginName
    password: Password


class UserView(BaseModel):
    username: str
    role: Role
    disabled: bool
    must_change_password: bool


class LoginResponse(BaseModel):
    token: str
    user: UserView
    idle_timeout_minutes: int


class PasswordChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: Password
    new_password: Password


class CreateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Username
    password: Password
    role: Role


class UpdateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Role | None = None
    disabled: bool | None = None
    password: Password | None = None


def _view(user: UserRecord | Principal) -> UserView:
    return UserView(
        username=user.username,
        role=user.role,
        disabled=getattr(user, "disabled", False),
        must_change_password=user.must_change_password,
    )


@auth_router.post("/login", response_model=LoginResponse)
def login(payload: LoginRequest, request: Request) -> LoginResponse:
    ip = client_ip(request)
    for tracker, key in ((ip_failures, ip), (user_failures, payload.username)):
        if tracker.exceeded(key):
            audit("login_locked_out", client_ip=ip, username=payload.username, scope=tracker.bucket)
            raise HTTPException(
                status_code=429,
                detail="Too many failed login attempts",
                headers={"Retry-After": str(tracker.retry_after(key))},
            )

    user = accounts.authenticate(payload.username, payload.password)
    if user is None:
        ip_failures.record(ip)
        user_failures.record(payload.username)
        audit("login_failed", client_ip=ip, username=payload.username)
        # One message for unknown user, wrong password and disabled account.
        raise HTTPException(status_code=401, detail="Invalid username or password")

    user_failures.clear(user.username)
    token = accounts.create_session(user.username)
    audit("login_succeeded", client_ip=ip, username=user.username, role=user.role.value)
    return LoginResponse(token=token, user=_view(user), idle_timeout_minutes=settings.session_idle_minutes)


@auth_router.post("/logout")
def logout(request: Request, principal: Principal = Depends(current_principal)) -> dict[str, str]:
    accounts.revoke_session(principal.session_hash)
    audit("logout", client_ip=client_ip(request), username=principal.username)
    return {"status": "logged_out"}


@auth_router.get("/me", response_model=UserView)
def me(principal: Principal = Depends(current_principal)) -> UserView:
    return _view(principal)


@auth_router.post("/password", response_model=UserView)
def change_password(
    payload: PasswordChangeRequest, request: Request, principal: Principal = Depends(current_principal)
) -> UserView:
    ip = client_ip(request)
    if ip_failures.exceeded(ip):
        raise HTTPException(status_code=429, detail="Too many failed attempts")
    # Re-authentication: a hijacked session alone must not be enough to take over the account.
    if accounts.authenticate(principal.username, payload.current_password) is None:
        ip_failures.record(ip)
        audit("password_change_failed", client_ip=ip, username=principal.username)
        raise HTTPException(status_code=403, detail="Current password is incorrect")
    if payload.new_password == payload.current_password:
        raise HTTPException(status_code=422, detail="New password must differ from the current one")
    try:
        accounts.set_password(
            principal.username, payload.new_password, must_change_password=False, keep_session=principal.session_hash
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    audit("password_changed", client_ip=ip, username=principal.username)
    return UserView(username=principal.username, role=principal.role, disabled=False, must_change_password=False)


@users_router.get("", response_model=list[UserView])
def list_users(_: Principal = Depends(require_role(Role.ADMIN))) -> list[UserView]:
    return [_view(user) for user in accounts.list_users()]


@users_router.post("", response_model=UserView, status_code=201)
def create_user(
    payload: CreateUserRequest, request: Request, principal: Principal = Depends(require_role(Role.ADMIN))
) -> UserView:
    try:
        user = accounts.create_user(payload.username, payload.password, payload.role, must_change_password=True)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except UserExistsError as exc:
        raise HTTPException(status_code=409, detail="Username already exists") from exc
    except UserLimitError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    audit(
        "user_created",
        client_ip=client_ip(request),
        actor=principal.username,
        username=user.username,
        role=user.role.value,
    )
    return _view(user)


@users_router.patch("/{username}", response_model=UserView)
def update_user(
    username: UsernamePath,
    payload: UpdateUserRequest,
    request: Request,
    principal: Principal = Depends(require_role(Role.ADMIN)),
) -> UserView:
    try:
        if payload.password is not None:
            validate_password_policy(payload.password, username)
        user = accounts.update_user(username, role=payload.role, disabled=payload.disabled)
        if payload.password is not None:
            # An administrator-set password is temporary: the owner must replace it at next login.
            accounts.set_password(username, payload.password, must_change_password=True)
            user = user.model_copy(update={"must_change_password": True})
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except UserNotFoundError as exc:
        raise HTTPException(status_code=404, detail="User not found") from exc
    except LastAdminError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    audit(
        "user_updated",
        client_ip=client_ip(request),
        actor=principal.username,
        username=username,
        role=payload.role.value if payload.role else None,
        disabled=payload.disabled,
        password_reset=payload.password is not None,
    )
    return _view(user)


@users_router.delete("/{username}")
def delete_user(
    username: UsernamePath, request: Request, principal: Principal = Depends(require_role(Role.ADMIN))
) -> dict[str, str]:
    if username == principal.username:
        raise HTTPException(status_code=409, detail="Administrators cannot delete their own account")
    try:
        accounts.delete_user(username)
    except UserNotFoundError as exc:
        raise HTTPException(status_code=404, detail="User not found") from exc
    except LastAdminError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    audit("user_deleted", client_ip=client_ip(request), actor=principal.username, username=username)
    return {"deleted": username}
