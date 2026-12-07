
from fastapi import APIRouter
from pydantic import BaseModel, EmailStr, Field

from backend.services import auth_service


router = APIRouter(prefix="/auth", tags=["Authentication"])


class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=150)
    email: EmailStr
    password: str = Field(min_length=8)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


@router.post("/register", status_code=201)
def register(request: RegisterRequest):
    return auth_service.register_user(
        full_name=request.full_name,
        email=str(request.email),
        password=request.password
    )


@router.post("/login")
def login(request: LoginRequest):
    return auth_service.login_user(
        email=str(request.email),
        password=request.password
    )
