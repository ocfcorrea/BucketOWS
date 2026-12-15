"""Roteadores versionados `/api/v1` do BucketOWS."""

from fastapi import APIRouter

from api.v1.admin_router import internal_backup_router
from api.v1.admin_router import router as admin_router
from api.v1.auth_router import router as auth_router
from api.v1.library_router import router as library_router
from api.v1.rag_chat_router import router as rag_chat_router

v1_router = APIRouter(prefix="/api/v1")
v1_router.include_router(auth_router)
v1_router.include_router(library_router)
v1_router.include_router(rag_chat_router)
v1_router.include_router(admin_router)
v1_router.include_router(internal_backup_router)

__all__ = ["v1_router"]
