"""Serviço de Autenticação, Sessões, Recuperação, Preparação Google OIDC e MFA TOTP."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import threading
from datetime import datetime, timedelta, timezone
from typing import (
    TYPE_CHECKING,
    Any,
    Dict,
    List,
    MutableMapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)
from urllib.parse import urlencode
from uuid import uuid4

import pyotp

from open_notebook.auth.models import (
    SERVICE_ACCOUNT_FORBIDDEN_SCOPES,
    SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES,
    ApiToken,
    AuthProviderType,
    GoogleAuthSettings,
    PermissionCatalog,
    RecoveryToken,
    RoleAssignment,
    ScopeType,
    ServiceAccount,
    User,
    UserCredential,
    UserIdentity,
    UserSession,
    UserStatus,
)
from open_notebook.auth.rbac import (
    MaintenanceModeError,
    PolicyDecisionPoint,
    PolicyRevisionConflictError,
    ResourceNode,
)
from open_notebook.database.state_store import PersistentIdentityMap, PersistentModelMap
from open_notebook.security.audit import AuditLogger
from open_notebook.security.crypto import SecretCipher, hash_token, verify_token_hash
from open_notebook.security.headers import LoginRateLimiter
from open_notebook.security.passwords import PasswordService
from open_notebook.security.secrets import get_secret_provider

if TYPE_CHECKING:
    from open_notebook.database.state_store import SurrealBackend


class AuthenticationFailure(Exception):
    """Falha genérica de autenticação sem enumeração de contas."""


class AccountLockedError(AuthenticationFailure):
    """Bloqueio temporário por excesso de tentativas."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__(
            f"Muitas tentativas inválidas. Tente novamente em {retry_after_seconds} segundos."
        )
        self.retry_after_seconds = retry_after_seconds


class BootstrapUnavailableError(RuntimeError):
    """Bootstrap inicial já utilizado ou não autorizado."""


class GoogleOIDCPreparation:
    """Preparação OIDC para Login com Google (Seções 15–16), desabilitada inicialmente."""

    GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
    REQUIRED_SCOPES = ("openid", "email", "profile")

    def __init__(self, settings: Optional[GoogleAuthSettings] = None) -> None:
        self.settings = settings or GoogleAuthSettings()
        self._pending_states: Dict[str, Dict[str, str]] = {}

    def build_authorization_url(self, redirect_uri: str) -> Tuple[str, str]:
        if not self.settings.google_auth_enabled or not self.settings.client_id:
            raise ValueError("Autenticação Google não está habilitada ou configurada.")
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        code_verifier = secrets.token_urlsafe(64)
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

        self._pending_states[state] = {
            "nonce": nonce,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
        }
        params = {
            "client_id": self.settings.client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(self.REQUIRED_SCOPES),
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        return f"{self.GOOGLE_AUTH_URL}?{urlencode(params)}", state

    def consume_state(self, state: str, redirect_uri: str) -> Dict[str, str]:
        data = self._pending_states.pop(state, None)
        if not data or data.get("redirect_uri") != redirect_uri:
            raise AuthenticationFailure("Estado OIDC inválido ou expirado.")
        return data

    def validate_id_token_claims(
        self,
        claims: Dict[str, object],
        *,
        expected_nonce: str,
        now_ts: Optional[int] = None,
    ) -> Tuple[str, Optional[str], bool]:
        """Valida issuer, audience, expiração, nonce, e-mail verificado e retorna `sub` estável."""
        now = now_ts or int(datetime.now(timezone.utc).timestamp())
        iss = str(claims.get("iss") or "")
        if iss not in ("https://accounts.google.com", "accounts.google.com"):
            raise AuthenticationFailure("Emissor OIDC inválido.")
        if claims.get("aud") != self.settings.client_id:
            raise AuthenticationFailure("Destinatário (aud) do token OIDC inválido.")
        raw_exp = claims.get("exp")
        exp = raw_exp if isinstance(raw_exp, int) else int(str(raw_exp or 0))
        if exp <= now:
            raise AuthenticationFailure("Token OIDC expirado.")
        if claims.get("nonce") != expected_nonce:
            raise AuthenticationFailure("Nonce OIDC inválido.")
        sub = str(claims.get("sub") or "").strip()
        if not sub:
            raise AuthenticationFailure("Identificador 'sub' ausente no token OIDC.")
        email = str(claims.get("email") or "").strip().lower() or None
        email_verified = bool(claims.get("email_verified"))
        if not email_verified:
            raise AuthenticationFailure("E-mail da conta Google não verificado.")

        if self.settings.allowed_domains and email:
            domain = email.split("@")[-1]
            if domain not in {d.lower() for d in self.settings.allowed_domains}:
                raise AuthenticationFailure("Domínio de e-mail não autorizado.")
        if self.settings.allowed_emails and email:
            if email not in {e.lower() for e in self.settings.allowed_emails}:
                raise AuthenticationFailure("Usuário não autorizado na política Google.")

        return sub, email, email_verified


class TOTPManager:
    """Suporte preparado a autenticação multifator via TOTP e códigos de recuperação."""

    def __init__(self, cipher: SecretCipher) -> None:
        self.cipher = cipher

    def enroll(self, username: str) -> Tuple[str, str, str]:
        raw_secret = pyotp.random_base32()
        uri = pyotp.totp.TOTP(raw_secret).provisioning_uri(
            name=username, issuer_name="BucketOWS"
        )
        encrypted_secret = self.cipher.encrypt(raw_secret, context=f"totp:{username}")
        return raw_secret, encrypted_secret, uri

    def verify_code(self, user: User, code: str) -> bool:
        if not user.totp_secret_encrypted:
            return False
        raw_secret = self.cipher.decrypt(
            user.totp_secret_encrypted, context=f"totp:{user.username}"
        )
        return pyotp.TOTP(raw_secret).verify(code.strip(), valid_window=1)

    @staticmethod
    def generate_recovery_codes(count: int = 8) -> Tuple[List[str], List[str]]:
        plain = [f"{secrets.token_hex(4)}-{secrets.token_hex(4)}" for _ in range(count)]
        hashed = [hash_token(c) for c in plain]
        return plain, hashed


class AuthService:
    """Gerenciador completo de usuários, sessões, recuperação, OIDC Google e service tokens."""

    def __init__(
        self,
        *,
        pdp: PolicyDecisionPoint,
        audit: AuditLogger,
        cipher: SecretCipher,
        session_pepper: str = "",
        idle_timeout_minutes: int = 60,
        absolute_timeout_hours: int = 12,
        backend: Optional["SurrealBackend"] = None,
    ) -> None:
        self._backend = backend
        self.pdp = pdp
        self.audit = audit
        self.cipher = cipher
        self.session_pepper = session_pepper
        self.idle_timeout_minutes = idle_timeout_minutes
        self.absolute_timeout_hours = absolute_timeout_hours
        self.passwords = PasswordService()
        self.rate_limiter = LoginRateLimiter()
        self.bootstrap_rate_limiter = LoginRateLimiter(
            max_attempts_per_ip=5,
            max_attempts_per_account=5,
            base_lockout_seconds=600,
            max_lockout_seconds=900,
        )
        self._bootstrap_lock = threading.Lock()
        self._recovery_issue_lock = threading.Lock()
        self._recovery_consume_lock = threading.Lock()
        self.totp = TOTPManager(cipher)

        self.users: PersistentModelMap[User] = PersistentModelMap(
            table="user", model_cls=User, backend=backend
        )
        self.credentials_by_user: MutableMapping[str, UserCredential] = PersistentModelMap(
            table="user_credential",
            model_cls=UserCredential,
            backend=backend,
            lookup_field="user_id",
            lookup_target_table="user",
            key_extractor=lambda c: c.user_id,
        )
        self.identities: MutableMapping[str, UserIdentity] = PersistentIdentityMap(
            table="user_identity", model_cls=UserIdentity, backend=backend
        )
        self.sessions_by_hash: PersistentModelMap[UserSession] = PersistentModelMap(
            table="user_session",
            model_cls=UserSession,
            backend=backend,
            lookup_field="token_hash",
            key_extractor=lambda s: s.token_hash,
        )
        self.recovery_tokens_by_hash: MutableMapping[str, RecoveryToken] = PersistentModelMap(
            table="recovery_token",
            model_cls=RecoveryToken,
            backend=backend,
            lookup_field="token_hash",
            key_extractor=lambda r: r.token_hash,
        )
        self.service_accounts: MutableMapping[str, ServiceAccount] = PersistentModelMap(
            table="service_account", model_cls=ServiceAccount, backend=backend
        )
        self.api_tokens_by_hash: MutableMapping[str, ApiToken] = PersistentModelMap(
            table="api_token",
            model_cls=ApiToken,
            backend=backend,
            lookup_field="token_hash",
            key_extractor=lambda t: t.token_hash,
        )
        self.pdp.set_service_account_lookup(self.service_accounts)
        self.pdp.set_user_lookup(self.users)
        self._google_settings = self._load_google_settings()
        self.google_oidc = GoogleOIDCPreparation(self._google_settings)
        self._mem_bootstrap_state: Dict[str, object] = {
            "initialized": False,
            "token_hash": None,
            "expires_at": None,
            "failed_attempts": 0,
            "locked_until": None,
            "completed_by": None,
            "completed_at": None,
        }
        self._init_env_bootstrap_state()

    @property
    def google_settings(self) -> GoogleAuthSettings:
        if self._backend is not None:
            self._google_settings = self._load_google_settings()
            self.google_oidc.settings = self._google_settings
        return self._google_settings

    @google_settings.setter
    def google_settings(self, value: GoogleAuthSettings) -> None:
        self._google_settings = value
        self.google_oidc.settings = value
        self.save_google_settings(value)

    def _load_google_settings(self) -> GoogleAuthSettings:
        if self._backend is None:
            return getattr(self, "_google_settings", GoogleAuthSettings())
        row = self._backend.get_by_id("google_auth_config:singleton", table="google_auth_config")
        if not row:
            return GoogleAuthSettings()
        return GoogleAuthSettings.model_validate(row)

    def save_google_settings(self, settings: Optional[GoogleAuthSettings] = None) -> None:
        cfg = settings or self._google_settings
        self._google_settings = cfg
        self.google_oidc.settings = cfg
        if self._backend is not None:
            self._backend.upsert_model("google_auth_config", "google_auth_config:singleton", cfg)

    def _find_user_by_username(self, norm_username: str) -> Optional[User]:
        if self._backend is not None:
            row = self._backend.find_one("user", "username", norm_username)
            return User.model_validate(row) if row else None
        for u in self.users.values():
            if u.username == norm_username:
                return u
        return None

    def _init_env_bootstrap_state(self) -> None:
        sec = get_secret_provider().get_secret("BOOTSTRAP_TOKEN")
        if not sec or not sec.strip():
            return
        state = self._get_bootstrap_state()
        if state.get("initialized"):
            return
        if not state.get("token_hash"):
            raw_hours = os.environ.get("BOOTSTRAP_TOKEN_TTL_HOURS", "").strip()
            raw_minutes = os.environ.get("BOOTSTRAP_TOKEN_TTL_MINUTES", "").strip()
            if raw_hours:
                ttl_min = max(1, int(raw_hours) * 60)
            elif raw_minutes:
                ttl_min = max(1, int(raw_minutes))
            else:
                ttl_min = 24 * 60
            self._save_bootstrap_state(
                initialized=False,
                token_hash=hash_token(sec.strip(), pepper=self.session_pepper),
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=ttl_min),
                failed_attempts=int(state.get("failed_attempts") or 0),  # type: ignore[arg-type]
                locked_until=state.get("locked_until"),  # type: ignore[arg-type]
            )

    def regenerate_bootstrap_token(self, raw_token: str, *, ttl_hours: int = 24) -> None:
        """Substitui o token de bootstrap expirado ou pendente apenas antes da conclusão inicial."""
        if self.is_bootstrap_completed() or self.has_superadmin():
            raise BootstrapUnavailableError(
                "Bootstrap já foi concluído; não é permitido regenerar token inicial."
            )
        self.configure_bootstrap_token(raw_token, ttl_minutes=max(1, int(ttl_hours) * 60))

    def _get_bootstrap_state(self) -> Dict[str, Any]:
        if self._backend is None:
            return dict(self._mem_bootstrap_state)
        row = self._backend.get_by_id("bootstrap_state:singleton", table="bootstrap_state")
        if not row:
            return {
                "initialized": False,
                "token_hash": None,
                "expires_at": None,
                "failed_attempts": 0,
                "locked_until": None,
                "completed_by": None,
                "completed_at": None,
            }
        return row

    @staticmethod
    def _parse_dt(val: Any) -> Optional[datetime]:
        if val is None:
            return None
        if isinstance(val, datetime):
            return val if val.tzinfo is not None else val.replace(tzinfo=timezone.utc)
        dt = datetime.fromisoformat(str(val).replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)

    def _save_bootstrap_state(
        self,
        *,
        initialized: bool,
        token_hash: Optional[str] = None,
        expires_at: Optional[datetime] = None,
        failed_attempts: int = 0,
        locked_until: Optional[datetime] = None,
        completed_by: Optional[str] = None,
        completed_at: Optional[datetime] = None,
    ) -> None:
        now = datetime.now(timezone.utc)
        if self._backend is None:
            self._mem_bootstrap_state.update(
                {
                    "initialized": initialized,
                    "token_hash": token_hash,
                    "expires_at": expires_at,
                    "failed_attempts": failed_attempts,
                    "locked_until": locked_until,
                    "completed_by": completed_by,
                    "completed_at": completed_at,
                    "updated_at": now,
                }
            )
            return
        from open_notebook.database.state_store import to_record_id

        rid = to_record_id("bootstrap_state", "singleton")
        self._backend.query(
            """
            UPSERT $rid CONTENT {
                initialized: $initialized,
                token_hash: $token_hash,
                expires_at: $expires_at,
                failed_attempts: $failed_attempts,
                locked_until: $locked_until,
                completed_by: $completed_by,
                completed_at: $completed_at,
                updated_at: $updated_at
            };
            """,
            {
                "rid": rid,
                "initialized": initialized,
                "token_hash": token_hash,
                "expires_at": self._parse_dt(expires_at),
                "failed_attempts": failed_attempts,
                "locked_until": self._parse_dt(locked_until),
                "completed_by": completed_by,
                "completed_at": self._parse_dt(completed_at),
                "updated_at": now,
            },
        )

    def configure_bootstrap_token(self, raw_token: str, *, ttl_minutes: int = 30) -> None:
        """Registra token aleatório temporário de uso único para inicialização segura."""
        if self.is_bootstrap_completed():
            raise BootstrapUnavailableError("Bootstrap já concluído permanentemente.")
        cleaned = raw_token.strip()
        if len(cleaned) < 16:
            raise ValueError("Token de inicialização deve ter ao menos 16 caracteres.")
        self._save_bootstrap_state(
            initialized=False,
            token_hash=hash_token(cleaned, pepper=self.session_pepper),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=max(1, ttl_minutes)),
            failed_attempts=0,
            locked_until=None,
        )

    def is_bootstrap_completed(self) -> bool:
        state = self._get_bootstrap_state()
        return bool(state.get("initialized"))

    def requires_bootstrap_token(self) -> bool:
        app_env = os.environ.get("APP_ENV", "production").strip().lower()
        if app_env in ("production", "prod", "staging"):
            return True
        if os.environ.get("REQUIRE_BOOTSTRAP_TOKEN", "true").strip().lower() == "false":
            return False
        env_tok = get_secret_provider().get_secret("BOOTSTRAP_TOKEN")
        state = self._get_bootstrap_state()
        return bool(env_tok or state.get("token_hash") or self._backend is not None)

    def has_superadmin(self) -> bool:
        return any(
            self.pdp.is_superadmin(user.id) and user.status == UserStatus.ACTIVE
            for user in self.users.values()
        )

    def _authorize_with_revision(
        self,
        actor_id: str,
        permission: str,
        resource: Optional[ResourceNode] = None,
        *,
        token_scopes: Optional[Set[str]] = None,
        reason: Optional[str] = None,
        action: Optional[str] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
    ) -> int:
        """Autoriza capturando policy revision ANTES da avaliação e retorna a revision capturada.

        Garante atomicidade: revision capturada -> autorização -> uso na transação.
        Se a autorização falhar, registra auditoria de denied e levanta PermissionError.

        Fail-closed de recurso (FINAL-01 / V03): somente ``None`` explícito significa
        operação global de sistema. Um recurso inválido (não ``ResourceNode``) nunca é
        convertido silenciosamente em avaliação global mais permissiva.
        """
        if resource is not None and not isinstance(resource, ResourceNode):
            self.audit.record(
                action=action or f"auth.{permission}.check",
                resource_type=resource_type or "resource",
                resource_id=resource_id or "invalid",
                outcome="denied",
                actor_id=actor_id,
                reason="Recurso inválido na fronteira de autorização (fail-closed).",
            )
            raise PermissionError(
                "Recurso inválido na fronteira de autorização; operação recusada (fail-closed)."
            )
        revision = self.pdp.current_policy_revision()
        decision = self.pdp.evaluate(
            actor_id, permission, resource, token_scopes=token_scopes
        )
        if not decision.allowed:
            self.audit.record(
                action=action or f"auth.{permission}.check",
                resource_type=resource_type or "unknown",
                resource_id=resource_id or "unknown",
                outcome="denied",
                actor_id=actor_id,
                reason=reason or decision.reason or f"Permissão '{permission}' negada.",
            )
            raise PermissionError(
                reason or decision.reason or f"Operador não possui permissão '{permission}'."
            )
        return revision

    def bootstrap_superadmin(
        self,
        *,
        username: str,
        full_name: str,
        password: str,
        email: Optional[str] = None,
        bootstrap_token: Optional[str] = None,
        source_ip: str = "127.0.0.1",
        via_cli: bool = True,
    ) -> User:
        """Cria o primeiro superadministrador uma única vez (Seção 2 da Auditoria Corretiva)."""
        with self._bootstrap_lock:
            state = self._get_bootstrap_state()
            if bool(state.get("initialized")) or self.has_superadmin():
                self.audit.record(
                    action="auth.bootstrap_superadmin",
                    resource_type="bootstrap_state",
                    resource_id="bootstrap_state:singleton",
                    outcome="denied",
                    source_ip=source_ip,
                    reason="Inicialização já concluída",
                )
                raise BootstrapUnavailableError(
                    "Inicialização já concluída: já existe um superadministrador ativo."
                )

            now = datetime.now(timezone.utc)
            locked_until = state.get("locked_until")
            if locked_until:
                lock_dt = (
                    datetime.fromisoformat(str(locked_until).replace("Z", "+00:00"))
                    if not isinstance(locked_until, datetime)
                    else locked_until
                )
                if lock_dt > now:
                    retry_after = max(1, int((lock_dt - now).total_seconds()))
                    raise AccountLockedError(retry_after)

            allowed_rate, retry_after = self.bootstrap_rate_limiter.check_allowed(
                "__bootstrap__", source_ip
            )
            if not allowed_rate:
                raise AccountLockedError(retry_after)

            env_secret = (get_secret_provider().get_secret("BOOTSTRAP_TOKEN") or "").strip()
            expected_hash = str(state.get("token_hash") or "").strip()
            if env_secret and not expected_hash:
                expected_hash = hash_token(env_secret, pepper=self.session_pepper)

            must_check_token = (not via_cli and self.requires_bootstrap_token()) or bool(
                expected_hash
            )
            if must_check_token:
                exp_raw = state.get("expires_at")
                if exp_raw:
                    exp_dt = (
                        datetime.fromisoformat(str(exp_raw).replace("Z", "+00:00"))
                        if not isinstance(exp_raw, datetime)
                        else exp_raw
                    )
                    if now >= exp_dt:
                        self.audit.record(
                            action="auth.bootstrap_superadmin",
                            resource_type="bootstrap_state",
                            resource_id="bootstrap_state:singleton",
                            outcome="failure",
                            source_ip=source_ip,
                            reason="Token de bootstrap expirado",
                        )
                        raise BootstrapUnavailableError("Token de inicialização expirado.")

                provided = (bootstrap_token or "").strip()
                provided_hash = hash_token(provided, pepper=self.session_pepper) if provided else ""
                valid_hash = bool(expected_hash) and bool(provided_hash) and hmac.compare_digest(
                    provided_hash, expected_hash
                )
                # Nunca aceitar segredo antigo do ambiente quando token_hash já está persistido/rotacionado
                if not valid_hash:
                    self.bootstrap_rate_limiter.record_failure("__bootstrap__", source_ip)
                    fails = int(state.get("failed_attempts") or 0) + 1  # type: ignore[arg-type]
                    new_lock = now + timedelta(minutes=15) if fails >= 5 else None
                    self._save_bootstrap_state(
                        initialized=False,
                        token_hash=state.get("token_hash"),  # type: ignore[arg-type]
                        expires_at=state.get("expires_at"),  # type: ignore[arg-type]
                        failed_attempts=fails,
                        locked_until=new_lock,
                    )
                    self.audit.record(
                        action="auth.bootstrap_superadmin",
                        resource_type="bootstrap_state",
                        resource_id="bootstrap_state:singleton",
                        outcome="denied",
                        source_ip=source_ip,
                        reason="BOOTSTRAP_TOKEN ausente ou inválido",
                    )
                    raise BootstrapUnavailableError(
                        "Token de inicialização (BOOTSTRAP_TOKEN) inválido ou ausente."
                    )

            # Valida entrada e política de senha ANTES de reivindicar o bootstrap.
            norm_username = username.strip().lower()
            if not norm_username or len(norm_username) < 3:
                raise ValueError("Nome de usuário deve ter ao menos 3 caracteres.")
            if self._find_user_by_username(norm_username) is not None:
                raise ValueError("Nome de usuário já está em uso.")
            self.passwords.validate_policy(
                password,
                username=norm_username,
                extra_forbidden=[full_name, email or ""],
            )

            if self._backend is not None:
                from open_notebook.database.state_store import (
                    SurrealTransactionError,
                    _prepare_payload,
                    to_record_id,
                )

                rid = to_record_id("bootstrap_state", "singleton")
                existing = self._backend.get_by_id(
                    "bootstrap_state:singleton", table="bootstrap_state"
                )
                if not existing:
                    self._backend.query_with_retry(
                        """
                        UPSERT $rid SET
                            initialized = initialized ?? false,
                            failed_attempts = failed_attempts ?? 0,
                            updated_at = updated_at ?? $now
                        RETURN AFTER;
                        """,
                        {"rid": rid, "now": now},
                        retry_already_exists=True,
                        idempotent=True,
                    )

                user = User(
                    username=norm_username,
                    full_name=full_name.strip(),
                    email=email.strip().lower() if email else None,
                    is_emergency_admin=True,
                    password_changed_at=now,
                )
                cred = UserCredential(
                    user_id=user.id,
                    password_hash=self.passwords.hash_password(password),
                )
                ident = UserIdentity(
                    user_id=user.id,
                    provider=AuthProviderType.LOCAL,
                    subject=norm_username,
                    email_at_link=user.email,
                    verified=True,
                )
                assignment = RoleAssignment(
                    subject_type="user",
                    subject_id=user.id,
                    role_id="role:superadmin",
                    scope_type=ScopeType.SYSTEM,
                    scope_id="system",
                    granted_by="bootstrap",
                )
                # Bootstrap atômico (FINAL-01 / F01-02): claim de uso único, usuário,
                # credencial, identidade, papel de superadmin e bump de política/epoch
                # na MESMA transação. Falha em qualquer passo reverte tudo (sem lockout).
                stmts: List[str] = ["BEGIN TRANSACTION;"]
                params: Dict[str, Any] = {
                    "boot_rid": rid,
                    "now": now,
                    "user_id_text": user.id,
                    "user_rid": to_record_id("user", user.id),
                    "user_data": _prepare_payload("user", user.model_dump(mode="python")),
                    "cred_rid": to_record_id("user_credential", cred.id),
                    "cred_data": _prepare_payload(
                        "user_credential", cred.model_dump(mode="python")
                    ),
                    "ident_rid": to_record_id("user_identity", ident.id),
                    "ident_data": _prepare_payload(
                        "user_identity", ident.model_dump(mode="python")
                    ),
                    "assign_rid": to_record_id("role_assignment", assignment.id),
                    "assign_data": _prepare_payload(
                        "role_assignment", assignment.model_dump(mode="python")
                    ),
                }
                stmts.append(
                    "LET $claimed = (UPDATE $boot_rid SET initialized = true, token_hash = NONE, "
                    "failed_attempts = 0, locked_until = NONE, completed_by = $user_id_text, "
                    "completed_at = $now, updated_at = $now WHERE initialized = false RETURN AFTER);"
                )
                stmts.append(
                    'IF array::len($claimed) != 1 { THROW "BOOTSTRAP_ALREADY_CLAIMED"; };'
                )
                self.pdp._append_policy_guard(stmts, params, None)
                stmts.append("UPSERT $user_rid CONTENT $user_data;")
                stmts.append("UPSERT $cred_rid CONTENT $cred_data;")
                stmts.append("UPSERT $ident_rid CONTENT $ident_data;")
                stmts.append("UPSERT $assign_rid CONTENT $assign_data;")
                stmts.append("UPDATE $user_rid SET permission_epoch += 1;")
                stmts.extend(["COMMIT TRANSACTION;", 'RETURN {status: "ok"};'])
                try:
                    self.pdp._execute_policy_transaction("\n".join(stmts), params)
                except MaintenanceModeError as exc:
                    raise BootstrapUnavailableError(
                        "Sistema em manutenção ou estado de política inválido; bootstrap bloqueado."
                    ) from exc
                except SurrealTransactionError as exc:
                    if (
                        exc.has_marker("BOOTSTRAP_ALREADY_CLAIMED")
                        or exc.has_marker("read or write conflict")
                        or exc.has_marker("can be retried")
                    ):
                        raise BootstrapUnavailableError(
                            "Inicialização já reivindicada concorrentemente."
                        ) from exc
                    raise
                self.bootstrap_rate_limiter.record_success("__bootstrap__", source_ip)
                self.audit.record(
                    action="users.create",
                    resource_type="user",
                    resource_id=user.id,
                    outcome="success",
                    actor_id=None,
                    details={"username": user.username},
                )
                self.audit.record(
                    action="auth.bootstrap_superadmin",
                    resource_type="user",
                    resource_id=user.id,
                    outcome="success",
                    actor_id=user.id,
                    actor_username=user.username,
                    source_ip=source_ip,
                )
                return user

            try:
                user = self.create_user(
                    username=username,
                    full_name=full_name,
                    password=password,
                    email=email,
                    actor_id=None,
                    is_emergency_admin=True,
                )
            except Exception:
                # Reverte estado se validação de senha ou criação do usuário falhar
                self._save_bootstrap_state(
                    initialized=False,
                    token_hash=state.get("token_hash"),  # type: ignore[arg-type]
                    expires_at=state.get("expires_at"),  # type: ignore[arg-type]
                    failed_attempts=int(state.get("failed_attempts") or 0),  # type: ignore[arg-type]
                )
                raise

            self.pdp.assign_role(
                RoleAssignment(
                    subject_type="user",
                    subject_id=user.id,
                    role_id="role:superadmin",
                    scope_type=ScopeType.SYSTEM,
                    scope_id="system",
                    granted_by="bootstrap",
                ),
                actor_is_superadmin=True,
            )
            self._save_bootstrap_state(
                initialized=True,
                token_hash=None,
                expires_at=None,
                failed_attempts=0,
                locked_until=None,
                completed_by=user.id,
                completed_at=now,
            )
            self.bootstrap_rate_limiter.record_success("__bootstrap__", source_ip)
            self.audit.record(
                action="auth.bootstrap_superadmin",
                resource_type="user",
                resource_id=user.id,
                outcome="success",
                actor_id=user.id,
                actor_username=user.username,
                source_ip=source_ip,
            )
            return user

    def create_user(
        self,
        *,
        username: str,
        full_name: str,
        password: str,
        email: Optional[str] = None,
        actor_id: Optional[str] = None,
        is_emergency_admin: bool = False,
    ) -> User:
        norm_username = username.strip().lower()
        if not norm_username or len(norm_username) < 3:
            raise ValueError("Nome de usuário deve ter ao menos 3 caracteres.")
        if self._find_user_by_username(norm_username) is not None:
            raise ValueError("Nome de usuário já está em uso.")

        self.passwords.validate_policy(
            password, username=norm_username, extra_forbidden=[full_name, email or ""]
        )
        user = User(
            username=norm_username,
            full_name=full_name.strip(),
            email=email.strip().lower() if email else None,
            is_emergency_admin=is_emergency_admin,
            password_changed_at=datetime.now(timezone.utc),
        )
        pw_hash = self.passwords.hash_password(password)
        cred = UserCredential(user_id=user.id, password_hash=pw_hash)
        ident = UserIdentity(
            user_id=user.id,
            provider=AuthProviderType.LOCAL,
            subject=norm_username,
            email_at_link=user.email,
            verified=True,
        )
        self.users[user.id] = user
        self.credentials_by_user[user.id] = cred
        self.identities[ident.id] = ident

        self.audit.record(
            action="users.create",
            resource_type="user",
            resource_id=user.id,
            outcome="success",
            actor_id=actor_id,
            details={"username": user.username},
        )
        return user

    def create_user_with_roles(
        self,
        *,
        username: str,
        full_name: str,
        password: str,
        email: Optional[str] = None,
        actor_id: str,
        role_ids: Sequence[str] = (),
        actor_is_superadmin: bool = False,
        actor_permissions: Optional[Set[str]] = None,
        expected_policy_revision: Optional[int] = None,
    ) -> User:
        """Cria usuário/credencial/identidade e atribui papéis na MESMA transação guardada.

        A criação do usuário (e cada atribuição) participa da fronteira transacional com
        checagem de revisão/manutenção, bump de política/epoch e outbox de auditoria; uma
        rejeição (revisão obsoleta, manutenção, papel inválido/sem autoridade) não deixa
        usuário, credencial, identidade, atribuição ou evento parciais.
        """
        norm_username = username.strip().lower()
        if not norm_username or len(norm_username) < 3:
            raise ValueError("Nome de usuário deve ter ao menos 3 caracteres.")
        if self._find_user_by_username(norm_username) is not None:
            raise ValueError("Nome de usuário já está em uso.")
        self.passwords.validate_policy(
            password, username=norm_username, extra_forbidden=[full_name, email or ""]
        )
        user = User(
            username=norm_username,
            full_name=full_name.strip(),
            email=email.strip().lower() if email else None,
            password_changed_at=datetime.now(timezone.utc),
        )
        pw_hash = self.passwords.hash_password(password)
        cred = UserCredential(user_id=user.id, password_hash=pw_hash)
        ident = UserIdentity(
            user_id=user.id,
            provider=AuthProviderType.LOCAL,
            subject=norm_username,
            email_at_link=user.email,
            verified=True,
        )
        assignments: List[RoleAssignment] = []
        for role_id in dict.fromkeys(str(r) for r in role_ids):
            assignment = RoleAssignment(
                subject_type="user",
                subject_id=user.id,
                role_id=role_id,
                scope_type=ScopeType.SYSTEM,
                scope_id="system",
                granted_by=actor_id,
            )
            self.pdp.validate_role_assignment(
                assignment,
                actor_is_superadmin=actor_is_superadmin,
                actor_permissions=actor_permissions,
                target_is_privileged=False,
            )
            assignments.append(assignment)
        if self._backend is not None:
            from open_notebook.database.state_store import (
                _prepare_payload,
                to_record_id,
            )

            stmts: List[str] = ["BEGIN TRANSACTION;"]
            params: Dict[str, Any] = {}
            self.pdp._append_policy_guard(stmts, params, expected_policy_revision)
            params["user_rid"] = to_record_id("user", user.id)
            params["user_data"] = _prepare_payload("user", user.model_dump(mode="python"))
            stmts.append("UPSERT $user_rid CONTENT $user_data;")
            params["cred_rid"] = to_record_id("user_credential", cred.id)
            params["cred_data"] = _prepare_payload(
                "user_credential", cred.model_dump(mode="python")
            )
            stmts.append("UPSERT $cred_rid CONTENT $cred_data;")
            params["ident_rid"] = to_record_id("user_identity", ident.id)
            params["ident_data"] = _prepare_payload(
                "user_identity", ident.model_dump(mode="python")
            )
            stmts.append("UPSERT $ident_rid CONTENT $ident_data;")
            self._append_policy_outbox(
                stmts,
                params,
                action="users.create",
                resource_type="user",
                resource_id=user.id,
                actor_id=actor_id,
                details={"username": user.username},
            )
            for idx, assignment in enumerate(assignments):
                params[f"assign_rid_{idx}"] = to_record_id(
                    "role_assignment", assignment.id
                )
                params[f"assign_data_{idx}"] = _prepare_payload(
                    "role_assignment", assignment.model_dump(mode="python")
                )
                stmts.append(f"UPSERT $assign_rid_{idx} CONTENT $assign_data_{idx};")
                stmts.append("UPDATE $user_rid SET permission_epoch += 1;")
                self._append_policy_outbox(
                    stmts,
                    params,
                    action="roles.assign",
                    resource_type="system",
                    resource_id="system",
                    actor_id=actor_id,
                    details={
                        "subject": user.id,
                        "role": assignment.role_id,
                        "via": "users.create",
                    },
                )
            stmts.extend(["COMMIT TRANSACTION;", 'RETURN {status: "ok"};'])
            self.pdp._execute_policy_transaction("\n".join(stmts), params)
            return user
        self.users[user.id] = user
        self.credentials_by_user[user.id] = cred
        self.identities[ident.id] = ident
        self.audit.record(
            action="users.create",
            resource_type="user",
            resource_id=user.id,
            outcome="success",
            actor_id=actor_id,
            details={"username": user.username},
        )
        for assignment in assignments:
            self.pdp.assignments.append(assignment)
            user.permission_epoch += 1
            self.audit.record(
                action="roles.assign",
                resource_type="system",
                resource_id="system",
                outcome="success",
                actor_id=actor_id,
                details={
                    "subject": user.id,
                    "role": assignment.role_id,
                    "via": "users.create",
                },
            )
        self.users[user.id] = user
        return user

    def login_local(
        self,
        *,
        username: str,
        password: str,
        source_ip: str = "127.0.0.1",
        user_agent: str = "unknown",
        totp_code: Optional[str] = None,
    ) -> Tuple[User, str, UserSession]:
        norm_username = username.strip().lower()
        allowed, retry_after = self.rate_limiter.check_allowed(norm_username, source_ip)
        if not allowed:
            self.audit.record_security(
                severity="medium",
                category="brute_force",
                message="Tentativas excessivas de login bloqueadas temporariamente.",
                source_ip=source_ip,
                metadata={"username": norm_username},
            )
            raise AccountLockedError(retry_after)

        user = self._find_user_by_username(norm_username)
        cred = self.credentials_by_user.get(user.id) if user else None

        if not user or not cred:
            # Constante de tempo contra enumeração de contas
            self.passwords.verify_dummy(password)
            self.rate_limiter.record_failure(norm_username, source_ip)
            self.audit.record(
                action="auth.login",
                resource_type="session",
                outcome="failure",
                source_ip=source_ip,
                reason="Credenciais inválidas",
                details={"username": norm_username},
            )
            raise AuthenticationFailure("Usuário ou senha inválidos.")

        if user.status != UserStatus.ACTIVE:
            self.passwords.verify_dummy(password)
            self.rate_limiter.record_failure(norm_username, source_ip)
            self.audit.record(
                action="auth.login",
                resource_type="session",
                outcome="denied",
                actor_id=user.id,
                source_ip=source_ip,
                reason=f"Conta em estado {user.status.value}",
            )
            raise AuthenticationFailure("Usuário ou senha inválidos.")

        if not self.passwords.verify_password(password, cred.password_hash):
            self.rate_limiter.record_failure(norm_username, source_ip)
            self.audit.record(
                action="auth.login",
                resource_type="session",
                outcome="failure",
                actor_id=user.id,
                source_ip=source_ip,
                reason="Senha incorreta",
            )
            raise AuthenticationFailure("Usuário ou senha inválidos.")

        if user.mfa_enabled:
            if not totp_code or not self.totp.verify_code(user, totp_code):
                self.rate_limiter.record_failure(norm_username, source_ip)
                raise AuthenticationFailure("Código MFA inválido ou ausente.")

        # Rehash transparente caso parâmetros Argon2id tenham evoluído
        if self.passwords.needs_rehash(cred.password_hash):
            cred.password_hash = self.passwords.hash_password(password)
            cred.updated_at = datetime.now(timezone.utc)
            self.credentials_by_user[user.id] = cred

        self.rate_limiter.record_success(norm_username, source_ip)
        raw_token, session = self._create_session(
            user=user, source_ip=source_ip, user_agent=user_agent
        )
        now_login = datetime.now(timezone.utc)
        patched_user = self.users.patch(
            user.id,
            {"last_login_at": now_login},
            where="status = 'active'",
        )
        if patched_user is None:
            self.revoke_session_by_id(user.id, session.id, actor_id=user.id)
            raise AuthenticationFailure("Conta indisponível.")
        user = patched_user
        self.audit.record(
            action="auth.login",
            resource_type="session",
            resource_id=session.id,
            outcome="success",
            actor_id=user.id,
            actor_username=user.username,
            source_ip=source_ip,
        )
        return user, raw_token, session

    def _create_session(
        self, *, user: User, source_ip: str, user_agent: str
    ) -> Tuple[str, UserSession]:
        raw_token = secrets.token_urlsafe(48)
        token_hash = hash_token(raw_token, pepper=self.session_pepper)
        now = datetime.now(timezone.utc)
        session = UserSession(
            user_id=user.id,
            token_hash=token_hash,
            csrf_token=secrets.token_urlsafe(32),
            created_at=now,
            last_activity_at=now,
            expires_at=now + timedelta(hours=self.absolute_timeout_hours),
            idle_timeout_minutes=self.idle_timeout_minutes,
            ip_address=source_ip,
            user_agent=user_agent[:200],
        )
        self.sessions_by_hash[token_hash] = session
        return raw_token, session

    def authenticate_session(self, raw_token: str) -> Tuple[User, UserSession]:
        if not raw_token:
            raise AuthenticationFailure("Sessão ausente.")
        t_hash = hash_token(raw_token, pepper=self.session_pepper)
        session = self.sessions_by_hash.get(t_hash)
        if not session or session.revoked:
            raise AuthenticationFailure("Sessão inválida ou revogada.")

        now = datetime.now(timezone.utc)
        if now >= session.expires_at:
            self.sessions_by_hash.patch(
                t_hash, {"revoked": True, "revoked_reason": "absolute_expiration"}
            )
            raise AuthenticationFailure("Sessão expirada.")

        idle_limit = timedelta(minutes=session.idle_timeout_minutes)
        if now - session.last_activity_at >= idle_limit:
            self.sessions_by_hash.patch(
                t_hash, {"revoked": True, "revoked_reason": "idle_timeout"}
            )
            raise AuthenticationFailure("Sessão expirada por inatividade.")

        user = self.users.get(session.user_id)
        if not user or user.status != UserStatus.ACTIVE:
            self.sessions_by_hash.patch(
                t_hash, {"revoked": True, "revoked_reason": "user_inactive"}
            )
            raise AuthenticationFailure("Conta indisponível.")

        patched_session = self.sessions_by_hash.patch(
            t_hash,
            {"last_activity_at": now},
            where="revoked = false",
        )
        if not patched_session or patched_session.revoked:
            raise AuthenticationFailure("Sessão revogada.")
        return user, patched_session

    def rotate_session(
        self, raw_token: str, *, source_ip: str = "127.0.0.1", user_agent: str = "unknown"
    ) -> Tuple[str, UserSession]:
        user, old = self.authenticate_session(raw_token)
        self.sessions_by_hash.patch(
            old.token_hash, {"revoked": True, "revoked_reason": "rotated"}
        )
        return self._create_session(user=user, source_ip=source_ip, user_agent=user_agent)

    def revoke_session_by_id(self, user_id: str, session_id: str, actor_id: str) -> bool:
        if self._backend is not None:
            from open_notebook.database.state_store import to_record_id

            rows = self._backend.query_with_retry(
                """
                UPDATE $sid SET revoked = true, revoked_reason = 'manual_revoke'
                WHERE user_id = $uid AND revoked = false
                RETURN AFTER;
                """,
                {
                    "sid": to_record_id("user_session", session_id),
                    "uid": to_record_id("user", user_id),
                },
            )
            if rows:
                self.audit.record(
                    action="auth.session.revoke",
                    resource_type="session",
                    resource_id=session_id,
                    outcome="success",
                    actor_id=actor_id,
                )
                return True
            return False

        for sess in self.sessions_by_hash.values():
            if sess.id == session_id and sess.user_id == user_id:
                sess.revoked = True
                sess.revoked_reason = "manual_revoke"
                self.sessions_by_hash[sess.token_hash] = sess
                self.audit.record(
                    action="auth.session.revoke",
                    resource_type="session",
                    resource_id=session_id,
                    outcome="success",
                    actor_id=actor_id,
                )
                return True
        return False

    def revoke_all_user_sessions(
        self, user_id: str, *, reason: str, actor_id: Optional[str] = None
    ) -> int:
        if self._backend is not None:
            from open_notebook.database.state_store import to_record_id

            rows = self._backend.query(
                """
                UPDATE user_session SET revoked = true, revoked_reason = $reason
                WHERE user_id = $uid AND revoked = false
                RETURN AFTER;
                """,
                {"uid": to_record_id("user", user_id), "reason": reason},
            )
            count = len(rows)
        else:
            count = 0
            for sess in self.sessions_by_hash.values():
                if sess.user_id == user_id and not sess.revoked:
                    sess.revoked = True
                    sess.revoked_reason = reason
                    self.sessions_by_hash[sess.token_hash] = sess
                    count += 1
        self.audit.record(
            action="auth.sessions.revoke_all",
            resource_type="user",
            resource_id=user_id,
            outcome="success",
            actor_id=actor_id,
            details={"revoked_count": count, "reason": reason},
        )
        return count

    def list_active_sessions(self, user_id: str) -> List[UserSession]:
        now = datetime.now(timezone.utc)
        return [
            s
            for s in self.sessions_by_hash.values()
            if s.user_id == user_id and not s.revoked and s.expires_at > now
        ]

    def verify_step_up(self, *, user_id: str, session_id: str, password: str) -> UserSession:
        """Reautenticação recente (step-up) para operações administrativas sensíveis."""
        user = self.users.get(user_id)
        cred = self.credentials_by_user.get(user_id)
        if not user or not cred or user.status != UserStatus.ACTIVE:
            raise AuthenticationFailure("Falha na reautenticação.")
        if not self.passwords.verify_password(password, cred.password_hash):
            self.audit.record(
                action="auth.step_up",
                resource_type="user",
                resource_id=user_id,
                outcome="denied",
                actor_id=user_id,
                reason="Senha incorreta no step-up",
            )
            raise AuthenticationFailure("Senha atual inválida para reautenticação.")
        now = datetime.now(timezone.utc)
        target_sess = next(
            (s for s in self.sessions_by_hash.values() if s.id == session_id and s.user_id == user_id),
            None,
        )
        if not target_sess or target_sess.revoked or target_sess.expires_at <= now:
            raise AuthenticationFailure("Sessão inválida para step-up.")
        updated_sess = self.sessions_by_hash.patch(
            target_sess.token_hash,
            {"last_step_up_at": now},
            where="revoked = false AND expires_at > time::now()",
        )
        if not updated_sess or updated_sess.revoked or updated_sess.expires_at <= now:
            raise AuthenticationFailure("Sessão revogada ou expirada durante reautenticação step-up.")
        self.audit.record(
            action="auth.step_up",
            resource_type="user",
            resource_id=user_id,
            outcome="success",
            actor_id=user_id,
        )
        return updated_sess

    def _ensure_recent_step_up(
        self,
        *,
        actor_id: str,
        session: Optional[UserSession] = None,
        step_up_password: Optional[str] = None,
        max_age_seconds: int = 600,
    ) -> None:
        now = datetime.now(timezone.utc)
        if step_up_password:
            cred = self.credentials_by_user.get(actor_id)
            if cred and self.passwords.verify_password(step_up_password, cred.password_hash):
                if session is not None:
                    updated_sess = self.sessions_by_hash.patch(
                        session.token_hash,
                        {"last_step_up_at": now},
                        where="revoked = false AND expires_at > time::now()",
                    )
                    if not updated_sess or updated_sess.revoked or updated_sess.expires_at <= now:
                        raise AuthenticationFailure("Sessão revogada ou expirada para step-up.")
                    session.last_step_up_at = updated_sess.last_step_up_at
                return
            raise AuthenticationFailure("Reautenticação step-up inválida.")
        if session is not None and session.last_step_up_at is not None:
            age = (now - session.last_step_up_at).total_seconds()
            if 0 <= age <= max_age_seconds:
                return
        raise AuthenticationFailure(
            "Operação sobre conta privilegiada exige reautenticação recente (step-up)."
        )

    def set_user_status(
        self,
        target_user_id: str,
        new_status: UserStatus,
        *,
        actor_id: str,
        library_service: Optional[object] = None,
        expected_policy_revision: Optional[int] = None,
        required_permission: Optional[str] = None,
    ) -> User:
        uid_full = target_user_id if ":" in target_user_id else f"user:{target_user_id}"
        user: Optional[User] = None

        if self._backend is not None:
            from open_notebook.database.state_store import (
                SurrealTransactionError,
                to_record_id,
            )

            tx_sql = "\n".join(
                [
                    "BEGIN TRANSACTION;",
                    "LET $policy_state = (SELECT version FROM system_state:policy);",
                    'IF array::len($policy_state) != 1 OR (($policy_state[0].version ?? -1) != $expected_revision) '
                    '{ THROW "POLICY_REVISION_CONFLICT"; };',
                    "LET $maintenance_state = (SELECT state FROM system_state:maintenance);",
                    'IF array::len($maintenance_state) != 1 OR (($maintenance_state[0].state ?? "missing") != "normal") '
                    '{ THROW "MAINTENANCE_MODE"; };',
                    "UPSERT system_state:policy SET key = 'policy', state = 'normal', "
                    "version = (version ?? 0) + 1, updated_at = time::now();",
                    "UPSERT system_setting:permission_epoch SET key = 'permission_epoch', "
                    "int_value = (int_value ?? 0) + 1, version = (version ?? 0) + 1, updated_at = time::now();",
                    "LET $before_super = fn::bucketows_active_superadmin_ids(NONE, NONE);",
                    "LET $after_super = fn::bucketows_active_superadmin_ids(NONE, $uid_text);",
                    'IF $status != "active" AND array::len($before_super) > 0 '
                    'AND array::len($after_super) == 0 { THROW "LAST_SUPERADMIN"; };',
                    'IF $status != "active" { UPSERT system_setting:superadmin_guard SET '
                    "key = 'superadmin_guard', int_value = (int_value ?? 0) + 1, "
                    "version = (version ?? 0) + 1, updated_at = time::now(); };",
                    "LET $updated = (UPDATE $uid SET status = $status RETURN AFTER);",
                    'IF array::len($updated) != 1 { THROW "USER_NOT_FOUND"; };',
                    "COMMIT TRANSACTION;",
                    "RETURN {status: $updated[0].status, user: $updated[0]};",
                ]
            )
            applied_user: Optional[User] = None
            for attempt in range(4):
                # Revisão lida ANTES de qualquer leitura/autorização nesta tentativa.
                revision = (
                    int(expected_policy_revision)
                    if attempt == 0 and expected_policy_revision is not None
                    else self.pdp.current_policy_revision()
                )
                if required_permission and not self.pdp.is_superadmin(actor_id):
                    revision = self._authorize_with_revision(
                        actor_id,
                        required_permission,
                        reason=f"Operador não possui permissão '{required_permission}' para alterar status.",
                        action="users.status.change",
                        resource_type="user",
                        resource_id=uid_full,
                    )
                    reason = (
                        f"Operador não possui permissão '{required_permission}' para alterar status."
                    )
                    self.audit.record(
                        action="users.status.change",
                        resource_type="user",
                        resource_id=uid_full,
                        outcome="denied",
                        actor_id=actor_id,
                        reason=reason,
                    )
                    raise PermissionError(reason)
                user = self.users.get(uid_full)
                if not user:
                    raise KeyError("Usuário não encontrado.")
                if actor_id != uid_full:
                    allowed, reason = self.pdp.can_administer_target(
                        actor_id,
                        uid_full,
                        action="status_change",
                        library_service=library_service,
                        target_is_emergency_admin=user.is_emergency_admin,
                    )
                    if not allowed:
                        self.audit.record(
                            action="users.status.change",
                            resource_type="user",
                            resource_id=uid_full,
                            outcome="denied",
                            actor_id=actor_id,
                            reason=reason,
                        )
                        raise PermissionError(reason)
                try:
                    result = self._backend.run_transaction(
                        tx_sql,
                        {
                            "uid": to_record_id("user", uid_full),
                            "uid_text": uid_full,
                            "status": new_status.value,
                            "expected_revision": revision,
                        },
                    )
                    payload = result[0] if result and isinstance(result[0], dict) else {}
                    row = payload.get("user") if isinstance(payload, dict) else None
                    if isinstance(row, dict):
                        try:
                            applied_user = User.model_validate(row)
                        except Exception:
                            applied_user = None
                    if applied_user is None:
                        refreshed = self.users.get(uid_full)
                        if refreshed is not None:
                            applied_user = refreshed
                    break
                except SurrealTransactionError as exc:
                    if exc.has_marker("LAST_SUPERADMIN"):
                        raise ValueError(
                            "Operação bloqueada: não é permitido desativar o último superadministrador."
                        ) from exc
                    if exc.has_marker("MAINTENANCE_MODE"):
                        raise MaintenanceModeError(
                            "Sistema em manutenção/migração: mutações administrativas bloqueadas."
                        ) from exc
                    if exc.has_marker("POLICY_REVISION_CONFLICT"):
                        if attempt < 3:
                            continue
                        raise PolicyRevisionConflictError(
                            "Política alterada durante atualização de status; reavalie e tente novamente."
                        ) from exc
                    if exc.has_marker("USER_NOT_FOUND"):
                        raise KeyError("Usuário não encontrado.") from exc
                    if exc.has_marker("read or write conflict") or exc.has_marker("can be retried"):
                        if attempt < 3:
                            import time

                            time.sleep(0.01 * (attempt + 1))
                            continue
                        raise ValueError(
                            "Operação bloqueada: conflito concorrente ao atualizar status. Tente novamente."
                        ) from exc
                    raise
            if applied_user is None:
                raise ValueError(
                    "Operação bloqueada: não foi possível confirmar a atualização de status com segurança."
                )
            user = applied_user
        else:
            if required_permission and not self.pdp.is_superadmin(actor_id):
                self._authorize_with_revision(
                    actor_id,
                    required_permission,
                    reason=f"Operador não possui permissão '{required_permission}' para alterar status.",
                    action="users.status.change",
                    resource_type="user",
                    resource_id=uid_full,
                )
            revision = (
                int(expected_policy_revision)
                if expected_policy_revision is not None
                else self.pdp.current_policy_revision()
            )
            user = self.users.get(uid_full)
            if not user:
                raise KeyError("Usuário não encontrado.")
            if actor_id != uid_full:
                allowed, reason = self.pdp.can_administer_target(
                    actor_id,
                    uid_full,
                    action="status_change",
                    library_service=library_service,
                    target_is_emergency_admin=user.is_emergency_admin,
                )
                if not allowed:
                    self.audit.record(
                        action="users.status.change",
                        resource_type="user",
                        resource_id=uid_full,
                        outcome="denied",
                        actor_id=actor_id,
                        reason=reason,
                    )
                    raise PermissionError(reason)
            if new_status != UserStatus.ACTIVE and self.pdp.is_superadmin(uid_full):
                active_supers = self.pdp.active_superadmin_user_ids()
                if uid_full in active_supers and len(active_supers) <= 1:
                    raise ValueError(
                        "Operação bloqueada: não é permitido desativar o último superadministrador."
                    )
            updated_user = self.users.patch(uid_full, {"status": new_status.value})
            if updated_user is not None:
                user = updated_user
            else:
                user.status = new_status
                self.users[user.id] = user
        if new_status != UserStatus.ACTIVE:
            self.revoke_all_user_sessions(
                uid_full, reason=f"status_{new_status.value}", actor_id=actor_id
            )
        self.audit.record(
            action="users.status.change",
            resource_type="user",
            resource_id=uid_full,
            outcome="success",
            actor_id=actor_id,
            details={"new_status": new_status.value},
        )
        return user

    def change_password(
        self,
        *,
        user_id: str,
        new_password: str,
        actor_id: str,
        current_password: Optional[str] = None,
        admin_override: bool = False,
        library_service: Optional[object] = None,
    ) -> None:
        user = self.users.get(user_id)
        cred = self.credentials_by_user.get(user_id)
        if not user or not cred:
            raise KeyError("Usuário não encontrado.")

        if not admin_override:
            if not current_password or not self.passwords.verify_password(
                current_password, cred.password_hash
            ):
                raise AuthenticationFailure("Senha atual inválida.")
        elif actor_id != user_id:
            self.pdp.ensure_can_administer_target(
                actor_id,
                user_id,
                action="password_change",
                library_service=library_service,
                target_is_emergency_admin=user.is_emergency_admin,
            )

        self.passwords.validate_policy(
            new_password,
            username=user.username,
            extra_forbidden=[user.full_name, user.email or ""],
        )
        now_pw = datetime.now(timezone.utc)
        new_hash = self.passwords.hash_password(new_password)
        if self._backend is not None:
            from open_notebook.database.state_store import (
                SurrealTransactionError,
                to_record_id,
            )

            uid = to_record_id("user", user_id)
            cred_rid = to_record_id("user_credential", cred.id)
            tx_sql = """
BEGIN TRANSACTION;
LET $cred_updated = (UPDATE $cred_rid SET password_hash = $new_hash, updated_at = $now
  WHERE user_id = $uid RETURN AFTER);
IF array::len($cred_updated) != 1 { THROW "CREDENTIAL_NOT_FOUND"; };
LET $user_updated = (UPDATE $uid SET password_changed_at = $now RETURN AFTER);
IF array::len($user_updated) != 1 { THROW "USER_NOT_FOUND"; };
LET $revoked_rows = (UPDATE user_session SET revoked = true, revoked_reason = 'password_changed'
  WHERE user_id = $uid AND revoked = false RETURN BEFORE);
COMMIT TRANSACTION;
RETURN {revoked_sessions: array::len($revoked_rows)};
"""
            try:
                result = self._backend.run_transaction(
                    tx_sql,
                    {"uid": uid, "cred_rid": cred_rid, "new_hash": new_hash, "now": now_pw},
                )
            except SurrealTransactionError as exc:
                if exc.has_marker("USER_NOT_FOUND") or exc.has_marker("CREDENTIAL_NOT_FOUND"):
                    raise KeyError("Usuário ou credencial não encontrada.") from exc
                raise
            payload = result[0] if result and isinstance(result[0], dict) else {}
            revoked_sessions = payload.get("revoked_sessions")
            revoked_count = (
                int(revoked_sessions) if isinstance(revoked_sessions, int) else 0
            )
            self.audit.record(
                action="users.password.change",
                resource_type="user",
                resource_id=user_id,
                outcome="success",
                actor_id=actor_id,
                details={"admin_override": admin_override},
            )
            self.audit.record(
                action="auth.sessions.revoke_all",
                resource_type="user",
                resource_id=user_id,
                outcome="success",
                actor_id=actor_id,
                details={"revoked_count": revoked_count, "reason": "password_changed"},
            )
            return

        cred.password_hash = new_hash
        cred.updated_at = now_pw
        self.credentials_by_user[user_id] = cred
        self.users.patch(user_id, {"password_changed_at": now_pw})
        self.revoke_all_user_sessions(user_id, reason="password_changed", actor_id=actor_id)
        self.audit.record(
            action="users.password.change",
            resource_type="user",
            resource_id=user_id,
            outcome="success",
            actor_id=actor_id,
            details={"admin_override": admin_override},
        )

    def create_recovery_token(
        self,
        *,
        target_user_id: str,
        created_by: str,
        ttl_minutes: int = 30,
        library_service: Optional[object] = None,
        session: Optional[UserSession] = None,
        step_up_password: Optional[str] = None,
        require_step_up_for_privileged: bool = True,
    ) -> str:
        target = self.users.get(target_user_id)
        if not target:
            raise KeyError("Usuário não encontrado.")
        creator = self.users.get(created_by)
        if not creator or creator.status != UserStatus.ACTIVE:
            raise PermissionError("Operador inválido ou inativo para emitir recuperação.")

        if target.status in (UserStatus.INACTIVE, UserStatus.BLOCKED, UserStatus.ARCHIVED):
            self.audit.record(
                action="auth.recovery_token.create",
                resource_type="user",
                resource_id=target_user_id,
                outcome="denied",
                actor_id=created_by,
                reason=f"Conta alvo em estado '{target.status.value}' não permite recuperação.",
            )
            raise PermissionError(
                "Conta desativada, bloqueada ou arquivada não é elegível para recuperação por token."
            )

        allowed, reason = self.pdp.can_administer_target(
            created_by,
            target_user_id,
            action="recovery_token",
            library_service=library_service,
            target_is_emergency_admin=target.is_emergency_admin,
        )
        if not allowed:
            self.audit.record(
                action="auth.recovery_token.create",
                resource_type="user",
                resource_id=target_user_id,
                outcome="denied",
                actor_id=created_by,
                reason=reason,
            )
            raise PermissionError(reason)

        if require_step_up_for_privileged and self.pdp.is_privileged_account(
            target_user_id, is_emergency_admin=target.is_emergency_admin
        ):
            try:
                self._ensure_recent_step_up(
                    actor_id=created_by,
                    session=session,
                    step_up_password=step_up_password,
                )
            except AuthenticationFailure as exc:
                self.audit.record(
                    action="auth.recovery_token.create",
                    resource_type="user",
                    resource_id=target_user_id,
                    outcome="denied",
                    actor_id=created_by,
                    reason=str(exc),
                )
                raise

        # Substituição atômica serializada por usuário: falha preserva token anterior; sucesso invalida os anteriores
        with self._recovery_issue_lock:
            raw = secrets.token_urlsafe(32)
            t_hash = hash_token(raw, pepper=self.session_pepper)
            rec = RecoveryToken(
                user_id=target_user_id,
                token_hash=t_hash,
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes),
                created_by=created_by,
            )
            if self._backend is not None:
                from open_notebook.database.state_store import (
                    _prepare_payload,
                    to_record_id,
                )

                uid_rid = to_record_id("user", target_user_id)
                rec_rid = to_record_id("recovery_token", rec.id)
                rec_data = _prepare_payload("recovery_token", rec.model_dump(mode="python"))
                self._backend.query_with_retry(
                    """
                    BEGIN TRANSACTION;
                    UPDATE recovery_token SET used = true WHERE user_id = $uid AND used = false;
                    UPSERT $rid CONTENT $data;
                    COMMIT TRANSACTION;
                    """,
                    {"uid": uid_rid, "rid": rec_rid, "data": rec_data},
                )
            else:
                changed_keys: list[tuple[str, RecoveryToken]] = []
                try:
                    for th, old_rec in list(self.recovery_tokens_by_hash.items()):
                        if old_rec.user_id == target_user_id and not old_rec.used:
                            changed_keys.append((th, old_rec))
                            self.recovery_tokens_by_hash[th] = old_rec.model_copy(
                                update={"used": True}
                            )
                    self.recovery_tokens_by_hash[t_hash] = rec
                except Exception:
                    mem = getattr(self.recovery_tokens_by_hash, "_mem", None)
                    if isinstance(mem, dict):
                        for th, prev_rec in changed_keys:
                            mem[th] = prev_rec
                        mem.pop(t_hash, None)
                    raise
            self.audit.record(
                action="auth.recovery_token.create",
                resource_type="user",
                resource_id=target_user_id,
                outcome="success",
                actor_id=created_by,
            )
            return raw

    def consume_recovery_token(
        self,
        *,
        raw_token: str,
        new_password: str,
        library_service: Optional[object] = None,
    ) -> None:
        t_hash = hash_token(raw_token, pepper=self.session_pepper)
        now = datetime.now(timezone.utc)
        captured_revision: Optional[int] = None

        with self._recovery_consume_lock:
            rec = self.recovery_tokens_by_hash.get(t_hash)
            if not rec or rec.used or now >= rec.expires_at:
                self.audit.record(
                    action="auth.recovery_token.consume",
                    resource_type="recovery_token",
                    outcome="denied",
                    reason="Token ausente, já utilizado ou expirado",
                )
                raise AuthenticationFailure("Token de recuperação inválido ou expirado.")

            user = self.users.get(rec.user_id)
            if not user or user.status in (
                UserStatus.INACTIVE,
                UserStatus.BLOCKED,
                UserStatus.ARCHIVED,
            ):
                self.audit.record(
                    action="auth.recovery_token.consume",
                    resource_type="user",
                    resource_id=rec.user_id,
                    outcome="denied",
                    reason="Conta alvo indisponível ou desativada no momento do consumo",
                )
                raise AuthenticationFailure("Token de recuperação inválido ou expirado.")

            # Revalida elegibilidade e permissão efetiva do emissor no momento do consumo (RG05-001)
            if rec.created_by and rec.created_by != rec.user_id:
                creator = self.users.get(rec.created_by)
                creator_active = bool(creator and creator.status == UserStatus.ACTIVE)
                creator_has_reset = False
                if creator_active:
                    try:
                        captured_revision = self._authorize_with_revision(
                            rec.created_by,
                            PermissionCatalog.USERS_RESET_PASSWORD,
                            reason="Emissor não possui mais permissão efetiva USERS_RESET_PASSWORD.",
                            action="auth.recovery_token.consume",
                            resource_type="user",
                            resource_id=rec.user_id,
                        )
                        creator_has_reset = True
                    except PermissionError:
                        creator_has_reset = False
                        captured_revision = None
                if not creator_active:
                    still_allowed, deny_reason = False, "Emissor do token inativo"
                elif not creator_has_reset:
                    still_allowed, deny_reason = (
                        False,
                        "Emissor não possui mais permissão efetiva USERS_RESET_PASSWORD.",
                    )
                else:
                    still_allowed, deny_reason = self.pdp.can_administer_target(
                        rec.created_by,
                        rec.user_id,
                        action="recovery_token",
                        library_service=library_service,
                        target_is_emergency_admin=user.is_emergency_admin,
                    )
                if not still_allowed:
                    self.audit.record(
                        action="auth.recovery_token.consume",
                        resource_type="user",
                        resource_id=rec.user_id,
                        outcome="denied",
                        actor_id=rec.created_by,
                        reason=deny_reason,
                    )
                    raise AuthenticationFailure("Token de recuperação inválido ou expirado.")

            # Valida política de senha ANTES de consumir o token (não corrompe token em senha inválida)
            self.passwords.validate_policy(
                new_password,
                username=user.username,
                extra_forbidden=[user.full_name, user.email or ""],
            )

            # Consumo atômico único vinculado à policy revision capturada na autorização.
            # Em persistência, token + senha + revogação de sessões são a MESMA transação:
            # política alterada, token já usado ou falha de credencial revertem tudo.
            if self._backend is not None:
                from open_notebook.database.state_store import (
                    SurrealTransactionError,
                    _normalize_from_surreal,
                    to_record_id,
                )

                cred = self.credentials_by_user.get(rec.user_id)
                if not cred:
                    self.audit.record(
                        action="auth.recovery_token.consume",
                        resource_type="user",
                        resource_id=rec.user_id,
                        outcome="denied",
                        actor_id=rec.created_by,
                        reason="Credencial ausente para consumo do token de recuperação.",
                    )
                    raise AuthenticationFailure("Token de recuperação inválido ou expirado.")
                revision_guard = (
                    'IF (($pol[0] ?? -1) != $expected_revision) '
                    '{ THROW "POLICY_REVISION_CONFLICT"; };'
                    if captured_revision is not None
                    else ""
                )
                tx_sql = f"""
BEGIN TRANSACTION;
LET $pol = (SELECT VALUE version FROM system_state:policy LIMIT 1);
{revision_guard}
LET $updated = (UPDATE $rid SET used = true
  WHERE token_hash = $th AND used = false AND expires_at > time::now()
  RETURN AFTER);
IF array::len($updated) != 1 {{ THROW "RECOVERY_TOKEN_INVALID"; }};
LET $cred_updated = (UPDATE $cred_rid SET password_hash = $new_hash, updated_at = $now
  WHERE user_id = $uid RETURN AFTER);
IF array::len($cred_updated) != 1 {{ THROW "RECOVERY_CREDENTIAL_MISSING"; }};
LET $user_updated = (UPDATE $uid SET password_changed_at = $now RETURN AFTER);
IF array::len($user_updated) != 1 {{ THROW "RECOVERY_USER_MISSING"; }};
LET $revoked_rows = (UPDATE user_session SET revoked = true, revoked_reason = 'password_changed'
  WHERE user_id = $uid AND revoked = false RETURN BEFORE);
COMMIT TRANSACTION;
RETURN {{token: $updated[0], revoked_sessions: array::len($revoked_rows)}};
"""
                tx_params: Dict[str, Any] = {
                    "rid": to_record_id("recovery_token", rec.id),
                    "th": t_hash,
                    "uid": to_record_id("user", rec.user_id),
                    "cred_rid": to_record_id("user_credential", cred.id),
                    "new_hash": self.passwords.hash_password(new_password),
                    "now": datetime.now(timezone.utc),
                }
                if captured_revision is not None:
                    tx_params["expected_revision"] = int(captured_revision)
                try:
                    tx_result = self._backend.run_transaction(tx_sql, tx_params)
                except SurrealTransactionError as exc:
                    if exc.has_marker("POLICY_REVISION_CONFLICT"):
                        self.audit.record(
                            action="auth.recovery_token.consume",
                            resource_type="user",
                            resource_id=rec.user_id,
                            outcome="denied",
                            actor_id=rec.created_by,
                            reason="Política alterada durante o consumo do token de recuperação.",
                        )
                    raise AuthenticationFailure(
                        "Token de recuperação inválido ou expirado."
                    ) from exc
                payload = tx_result[0] if tx_result and isinstance(tx_result[0], dict) else {}
                token_row = payload.get("token")
                if not isinstance(token_row, dict):
                    raise AuthenticationFailure("Token de recuperação inválido ou expirado.")
                updated_rec = RecoveryToken.model_validate(_normalize_from_surreal(token_row))
                if not updated_rec.used:
                    raise AuthenticationFailure("Token de recuperação inválido ou expirado.")
                revoked_sessions = payload.get("revoked_sessions")
                revoked_count = (
                    int(revoked_sessions) if isinstance(revoked_sessions, int) else 0
                )
                self.audit.record(
                    action="users.password.change",
                    resource_type="user",
                    resource_id=rec.user_id,
                    outcome="success",
                    actor_id=rec.user_id,
                    details={"admin_override": True, "via": "recovery_token"},
                )
                self.audit.record(
                    action="auth.sessions.revoke_all",
                    resource_type="user",
                    resource_id=rec.user_id,
                    outcome="success",
                    actor_id=rec.user_id,
                    details={"revoked_count": revoked_count, "reason": "password_changed"},
                )
                self.audit.record(
                    action="auth.recovery_token.consume",
                    resource_type="user",
                    resource_id=rec.user_id,
                    outcome="success",
                    actor_id=rec.user_id,
                )
                return

            if (
                captured_revision is not None
                and self.pdp.current_policy_revision() != captured_revision
            ):
                self.audit.record(
                    action="auth.recovery_token.consume",
                    resource_type="user",
                    resource_id=rec.user_id,
                    outcome="denied",
                    actor_id=rec.created_by,
                    reason="Política alterada durante o consumo do token de recuperação.",
                )
                raise AuthenticationFailure("Token de recuperação inválido ou expirado.")
            rec.used = True
            self.recovery_tokens_by_hash[t_hash] = rec

        self.change_password(
            user_id=rec.user_id,
            new_password=new_password,
            actor_id=rec.user_id,
            admin_override=True,
        )
        self.audit.record(
            action="auth.recovery_token.consume",
            resource_type="user",
            resource_id=rec.user_id,
            outcome="success",
            actor_id=rec.user_id,
        )

    def link_google_identity_authenticated(
        self,
        *,
        user_id: str,
        google_sub: str,
        email: str,
        email_verified: bool,
        actor_id: str,
    ) -> UserIdentity:
        """Vincula identidade Google somente mediante prova de controle da conta (nunca auto-link)."""
        if not email_verified:
            raise AuthenticationFailure("E-mail Google precisa estar verificado.")
        if user_id not in self.users:
            raise KeyError("Usuário não encontrado.")
        for ident in self.identities.values():
            if ident.provider == AuthProviderType.GOOGLE_OIDC and ident.subject == google_sub:
                if ident.user_id != user_id:
                    raise ValueError(
                        "Esta identidade Google já está vinculada a outra conta."
                    )
                return ident
        ident = UserIdentity(
            user_id=user_id,
            provider=AuthProviderType.GOOGLE_OIDC,
            subject=google_sub,
            email_at_link=email.lower(),
            verified=True,
        )
        self.identities[ident.id] = ident
        self.audit.record(
            action="auth.google.link",
            resource_type="user",
            resource_id=user_id,
            outcome="success",
            actor_id=actor_id,
            details={"google_sub": google_sub},
        )
        return ident

    def login_google_by_sub(
        self, *, google_sub: str, source_ip: str = "127.0.0.1", user_agent: str = "unknown"
    ) -> Tuple[User, str, UserSession]:
        """Autentica usuário exclusivamente pelo `sub` imutável previamente vinculado (nunca só por e-mail)."""
        matched = next(
            (
                i
                for i in self.identities.values()
                if i.provider == AuthProviderType.GOOGLE_OIDC
                and i.subject == google_sub
                and i.active
                and i.verified
            ),
            None,
        )
        if not matched:
            raise AuthenticationFailure(
                "Conta Google não vinculada a um usuário autorizado."
            )
        user = self.users.get(matched.user_id)
        if not user or user.status != UserStatus.ACTIVE:
            raise AuthenticationFailure("Conta indisponível.")
        matched.last_used_at = datetime.now(timezone.utc)
        self.identities[matched.id] = matched
        raw_token, session = self._create_session(
            user=user, source_ip=source_ip, user_agent=user_agent
        )
        return user, raw_token, session

    @staticmethod
    def _append_policy_outbox(
        stmts: List[str],
        params: Dict[str, Any],
        *,
        action: str,
        resource_type: str,
        resource_id: str,
        actor_id: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Anexa evento de auditoria na outbox à MESMA transação da mutação administrativa."""
        from open_notebook.security.audit import AuditLogger

        outbox_sql, extra = AuditLogger.build_outbox_upsert(
            outbox_id=uuid4().hex,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome="success",
            actor_id=actor_id,
            details=details or {},
        )
        # Parâmetros únicos por evento: múltiplos eventos na mesma transação (ex.: users.create +
        # roles.assign ou revoke + update de conta de serviço) não podem sobrescrever uns aos outros.
        suffix = uuid4().hex[:10]
        rid_key = f"outbox_rid_{suffix}"
        data_key = f"outbox_data_{suffix}"
        outbox_sql = (
            outbox_sql.replace("$outbox_rid", f"${rid_key}")
            .replace("$outbox_data", f"${data_key}")
        )
        stmts.append(outbox_sql)
        params[rid_key] = extra["outbox_rid"]
        params[data_key] = extra["outbox_data"]

    def create_service_token(
        self,
        *,
        name: str,
        scopes: set[str],
        library_ids: set[str],
        created_by: str,
        expires_days: int = 90,
        library_service: Optional[object] = None,
        expected_policy_revision: Optional[int] = None,
    ) -> Tuple[ServiceAccount, str, ApiToken]:
        creator = self.users.get(created_by)
        if not creator or creator.status != UserStatus.ACTIVE:
            raise PermissionError("Operador inválido ou inativo para emitir token de serviço.")
        if not scopes:
            raise ValueError("Token de serviço exige ao menos um escopo válido.")

        unknown_scopes = set(scopes) - PermissionCatalog.all_permissions()
        if unknown_scopes:
            raise ValueError(f"Escopos desconhecidos rejeitados: {sorted(unknown_scopes)}")
        forbidden = set(scopes) & SERVICE_ACCOUNT_FORBIDDEN_SCOPES
        if forbidden:
            raise PermissionError(
                f"Escopos administrativos não delegáveis a conta de serviço: {sorted(forbidden)}"
            )

        clean_libs = {lid for lid in library_ids if lid}
        # Nota: library_ids vazio é permitido (fail-closed: nenhuma biblioteca autorizada).
        # A UI administrativa exige biblioteca para escopos documentais; a API preserva o
        # contrato RG05-002 (conta sem bibliotecas não acessa nada).
        if library_service is not None and clean_libs:
            libs = getattr(library_service, "libraries", {}) or {}
            for lid in clean_libs:
                lib = libs.get(lid)
                if lib is None or getattr(lib, "deleted_at", None) is not None:
                    raise ValueError(f"Biblioteca inexistente no escopo do token: {lid}")

        creator_is_super = self.pdp.is_superadmin(created_by)
        if not creator_is_super:
            for sc in scopes:
                if sc in SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES:
                    self._authorize_with_revision(
                        created_by, sc,
                        reason=f"Operador não possui permissão delegável '{sc}' no sistema.",
                        action="service_account.create_token",
                        resource_type="service_account",
                        resource_id=f"pending:{name}",
                    )
            for lid in clean_libs:
                if library_service is not None:
                    node = library_service.library_node(lid)  # type: ignore[attr-defined]
                    self._authorize_with_revision(
                        created_by, PermissionCatalog.LIBRARIES_READ, node,
                        reason=f"Operador não possui autorização sobre a biblioteca '{lid}'.",
                        action="service_account.create_token",
                        resource_type="library",
                        resource_id=lid,
                    )
                    for sc in scopes:
                        if sc in SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES:
                            continue
                        self._authorize_with_revision(
                            created_by, sc, node,
                            reason=f"Operador não possui permissão delegável '{sc}' na biblioteca '{lid}'.",
                            action="service_account.create_token",
                            resource_type="library",
                            resource_id=lid,
                        )

        svc = ServiceAccount(
            name=name,
            scopes=set(scopes),
            library_ids=clean_libs,
            created_by=created_by,
        )
        raw = f"bkt_{secrets.token_urlsafe(36)}"
        t_hash = hash_token(raw, pepper=self.session_pepper)
        tok = ApiToken(
            service_account_id=svc.id,
            name=f"{name}-default",
            token_hash=t_hash,
            prefix=raw[:12],
            scopes=set(scopes),
            expires_at=datetime.now(timezone.utc) + timedelta(days=expires_days),
        )
        details = {"scopes": sorted(scopes), "library_ids": sorted(clean_libs)}
        if self._backend is not None:
            from open_notebook.database.state_store import (
                _prepare_payload,
                to_record_id,
            )

            stmts = ["BEGIN TRANSACTION;"]
            params: Dict[str, Any] = {
                "srid": to_record_id("service_account", svc.id),
                "sdata": _prepare_payload("service_account", svc.model_dump(mode="python")),
                "trid": to_record_id("api_token", tok.id),
                "tdata": _prepare_payload("api_token", tok.model_dump(mode="python")),
            }
            self.pdp._append_policy_guard(stmts, params, expected_policy_revision)
            stmts.append("UPSERT $srid CONTENT $sdata;")
            stmts.append("UPSERT $trid CONTENT $tdata;")
            self._append_policy_outbox(
                stmts,
                params,
                action="integrations.api_token.create",
                resource_type="service_account",
                resource_id=svc.id,
                actor_id=created_by,
                details=details,
            )
            stmts.extend(["COMMIT TRANSACTION;", 'RETURN {status: "ok"};'])
            self.pdp._execute_policy_transaction("\n".join(stmts), params)
        else:
            self.service_accounts[svc.id] = svc
            self.api_tokens_by_hash[t_hash] = tok
            self.audit.record(
                action="integrations.api_token.create",
                resource_type="service_account",
                resource_id=svc.id,
                outcome="success",
                actor_id=created_by,
                details=details,
            )
        return svc, raw, tok

    def update_service_account(
        self,
        service_account_id: str,
        *,
        actor_id: str,
        library_ids: Optional[set[str]] = None,
        scopes: Optional[set[str]] = None,
        active: Optional[bool] = None,
        library_service: Optional[object] = None,
        expected_policy_revision: Optional[int] = None,
    ) -> ServiceAccount:
        svc = self.service_accounts.get(service_account_id)
        if not svc:
            raise KeyError("Conta de serviço não encontrada.")

        # 1. Valida integralmente TODOS os campos antes de qualquer mutação (tudo ou nada)
        next_scopes = set(svc.scopes)
        if scopes is not None:
            if not scopes:
                raise ValueError("Escopos não podem ficar vazios.")
            unknown = set(scopes) - PermissionCatalog.all_permissions()
            if unknown:
                raise ValueError(f"Escopos desconhecidos: {sorted(unknown)}")
            if set(scopes) & SERVICE_ACCOUNT_FORBIDDEN_SCOPES:
                raise PermissionError("Escopos administrativos não permitidos em conta de serviço.")
            next_scopes = set(scopes)

        next_libs = set(svc.library_ids)
        if library_ids is not None:
            next_libs = {lid for lid in library_ids if lid}
            if library_service is not None and next_libs:
                libs = getattr(library_service, "libraries", {}) or {}
                for lid in next_libs:
                    lib = libs.get(lid)
                    if lib is None or getattr(lib, "deleted_at", None) is not None:
                        raise ValueError(f"Biblioteca inexistente: {lid}")

        next_active = svc.active if active is None else bool(active)

        # 2. Validação de delegação pelo operador (para escopos, bibliotecas ou desativação)
        will_deactivate = active is not None and not next_active
        has_config_changes = (
            library_ids is not None
            or scopes is not None
            or (active is not None and next_active)
        )
        actor_is_super = self.pdp.is_superadmin(actor_id)
        if not actor_is_super:
            if will_deactivate:
                self._authorize_with_revision(
                    actor_id, PermissionCatalog.API_TOKENS_REVOKE,
                    reason="Operador não possui permissão 'api_tokens.revoke' para desativar conta de serviço.",
                    action="service_account.deactivate",
                    resource_type="service_account",
                    resource_id=service_account_id,
                )
            if (has_config_changes or not will_deactivate):
                self._authorize_with_revision(
                    actor_id, PermissionCatalog.API_TOKENS_CREATE,
                    reason="Operador não possui permissão para gerenciar contas de serviço.",
                    action="service_account.update",
                    resource_type="service_account",
                    resource_id=service_account_id,
                )
            added_libs = next_libs - set(svc.library_ids)
            check_libs = next_libs if (scopes is not None or added_libs) else set()
            if has_config_changes:
                for sc in next_scopes:
                    if sc in SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES:
                        continue
                    self._authorize_with_revision(
                        actor_id, sc,
                        reason=f"Operador não possui permissão delegável '{sc}' no sistema.",
                        action="service_account.update",
                        resource_type="service_account",
                        resource_id=service_account_id,
                    )
                for lid in check_libs:
                    if library_service is not None:
                        node = library_service.library_node(lid)  # type: ignore[attr-defined]
                        self._authorize_with_revision(
                            actor_id, PermissionCatalog.LIBRARIES_READ, node,
                            reason=f"Operador não possui autorização sobre a biblioteca '{lid}'.",
                            action="service_account.update",
                            resource_type="library",
                            resource_id=lid,
                        )
                        for sc in next_scopes:
                            if sc in SERVICE_ACCOUNT_SYSTEM_ALLOWED_SCOPES:
                                continue
                            self._authorize_with_revision(
                                actor_id, sc, node,
                                reason=f"Operador não pode delegar '{sc}' na biblioteca '{lid}'.",
                                action="service_account.update",
                                resource_type="library",
                                resource_id=lid,
                            )

        # 3. Persiste conta e tokens juntos de forma consistente (incluindo revogação quando active=False)
        updated_svc = svc.model_copy(
            update={
                "scopes": next_scopes,
                "library_ids": next_libs,
                "active": next_active,
            }
        )
        matching_tokens = [
            tok
            for tok in self.api_tokens_by_hash.values()
            if tok.service_account_id == service_account_id
        ]
        revoked_count = 0
        updated_tokens: list[ApiToken] = []
        for tok in matching_tokens:
            new_tok_scopes = tok.scopes & next_scopes if scopes is not None else set(tok.scopes)
            new_revoked = True if will_deactivate else tok.revoked
            if will_deactivate and not tok.revoked:
                revoked_count += 1
            if new_tok_scopes != tok.scopes or new_revoked != tok.revoked:
                updated_tokens.append(
                    tok.model_copy(update={"scopes": new_tok_scopes, "revoked": new_revoked})
                )

        if self._backend is not None:
            from open_notebook.database.state_store import (
                _prepare_payload,
                to_record_id,
            )

            srid = to_record_id("service_account", updated_svc.id)
            sdata = _prepare_payload("service_account", updated_svc.model_dump(mode="python"))
            params: Dict[str, Any] = {"srid": srid, "sdata": sdata}
            stmts = ["BEGIN TRANSACTION;"]
            self.pdp._append_policy_guard(stmts, params, expected_policy_revision)
            stmts.append("UPSERT $srid CONTENT $sdata;")
            for idx, utok in enumerate(updated_tokens):
                trid_key = f"trid_{idx}"
                tdata_key = f"tdata_{idx}"
                params[trid_key] = to_record_id("api_token", utok.id)
                params[tdata_key] = _prepare_payload("api_token", utok.model_dump(mode="python"))
                stmts.append(f"UPSERT ${trid_key} CONTENT ${tdata_key};")
            if will_deactivate:
                self._append_policy_outbox(
                    stmts,
                    params,
                    action="integrations.service_account.revoke",
                    resource_type="service_account",
                    resource_id=service_account_id,
                    actor_id=actor_id,
                    details={"revoked_tokens": revoked_count},
                )
            self._append_policy_outbox(
                stmts,
                params,
                action="integrations.service_account.update",
                resource_type="service_account",
                resource_id=updated_svc.id,
                actor_id=actor_id,
                details={"library_ids": sorted(updated_svc.library_ids), "active": updated_svc.active},
            )
            stmts.extend(["COMMIT TRANSACTION;", 'RETURN {status: "ok"};'])
            self.pdp._execute_policy_transaction("\n".join(stmts), params)
        else:
            for utok in updated_tokens:
                self.api_tokens_by_hash[utok.token_hash] = utok
            self.service_accounts[updated_svc.id] = updated_svc
            if will_deactivate:
                self.audit.record(
                    action="integrations.service_account.revoke",
                    resource_type="service_account",
                    resource_id=service_account_id,
                    outcome="success",
                    actor_id=actor_id,
                    details={"revoked_tokens": revoked_count},
                )
            self.audit.record(
                action="integrations.service_account.update",
                resource_type="service_account",
                resource_id=updated_svc.id,
                outcome="success",
                actor_id=actor_id,
                details={"library_ids": sorted(updated_svc.library_ids), "active": updated_svc.active},
            )
        return updated_svc

    def revoke_api_token(
        self,
        token_id: str,
        *,
        actor_id: str,
        expected_policy_revision: Optional[int] = None,
    ) -> ApiToken:
        if not self.pdp.is_superadmin(actor_id):
            self._authorize_with_revision(
                actor_id, PermissionCatalog.API_TOKENS_REVOKE,
                reason="Operador não possui permissão para revogar tokens de API.",
                action="api_token.revoke",
                resource_type="api_token",
                resource_id=token_id,
            )
        for tok in list(self.api_tokens_by_hash.values()):
            if tok.id == token_id:
                revoked_tok = tok.model_copy(update={"revoked": True})
                if self._backend is not None:
                    from open_notebook.database.state_store import (
                        _prepare_payload,
                        to_record_id,
                    )

                    stmts = ["BEGIN TRANSACTION;"]
                    params: Dict[str, Any] = {
                        "trid": to_record_id("api_token", revoked_tok.id),
                        "tdata": _prepare_payload(
                            "api_token", revoked_tok.model_dump(mode="python")
                        ),
                    }
                    self.pdp._append_policy_guard(stmts, params, expected_policy_revision)
                    stmts.append("UPSERT $trid CONTENT $tdata;")
                    self._append_policy_outbox(
                        stmts,
                        params,
                        action="integrations.api_token.revoke",
                        resource_type="api_token",
                        resource_id=revoked_tok.id,
                        actor_id=actor_id,
                        details={"service_account_id": revoked_tok.service_account_id},
                    )
                    stmts.extend(["COMMIT TRANSACTION;", 'RETURN {status: "ok"};'])
                    self.pdp._execute_policy_transaction("\n".join(stmts), params)
                else:
                    self.api_tokens_by_hash[tok.token_hash] = revoked_tok
                    self.audit.record(
                        action="integrations.api_token.revoke",
                        resource_type="api_token",
                        resource_id=tok.id,
                        outcome="success",
                        actor_id=actor_id,
                        details={"service_account_id": tok.service_account_id},
                    )
                return revoked_tok
        raise KeyError("Token de API não encontrado.")

    def revoke_service_account(
        self,
        service_account_id: str,
        *,
        actor_id: str,
        expected_policy_revision: Optional[int] = None,
    ) -> int:
        if not self.pdp.is_superadmin(actor_id):
            self._authorize_with_revision(
                actor_id, PermissionCatalog.API_TOKENS_REVOKE,
                reason="Operador não possui permissão para revogar conta de serviço.",
                action="service_account.revoke",
                resource_type="service_account",
                resource_id=service_account_id,
            )
        svc = self.service_accounts.get(service_account_id)
        if not svc:
            raise KeyError("Conta de serviço não encontrada.")
        updated_svc = svc.model_copy(update={"active": False})
        revoked_tokens = 0
        updated_tokens: list[ApiToken] = []
        for tok in list(self.api_tokens_by_hash.values()):
            if tok.service_account_id == service_account_id and not tok.revoked:
                updated_tokens.append(tok.model_copy(update={"revoked": True}))
                revoked_tokens += 1
        if self._backend is not None:
            from open_notebook.database.state_store import (
                _prepare_payload,
                to_record_id,
            )

            stmts = ["BEGIN TRANSACTION;"]
            params: Dict[str, Any] = {
                "srid": to_record_id("service_account", updated_svc.id),
                "sdata": _prepare_payload("service_account", updated_svc.model_dump(mode="python")),
            }
            self.pdp._append_policy_guard(stmts, params, expected_policy_revision)
            stmts.append("UPSERT $srid CONTENT $sdata;")
            for idx, utok in enumerate(updated_tokens):
                trid_key = f"trid_{idx}"
                tdata_key = f"tdata_{idx}"
                params[trid_key] = to_record_id("api_token", utok.id)
                params[tdata_key] = _prepare_payload("api_token", utok.model_dump(mode="python"))
                stmts.append(f"UPSERT ${trid_key} CONTENT ${tdata_key};")
            self._append_policy_outbox(
                stmts,
                params,
                action="integrations.service_account.revoke",
                resource_type="service_account",
                resource_id=service_account_id,
                actor_id=actor_id,
                details={"revoked_tokens": revoked_tokens},
            )
            stmts.extend(["COMMIT TRANSACTION;", 'RETURN {status: "ok"};'])
            self.pdp._execute_policy_transaction("\n".join(stmts), params)
        else:
            self.service_accounts[updated_svc.id] = updated_svc
            for utok in updated_tokens:
                self.api_tokens_by_hash[utok.token_hash] = utok
            self.audit.record(
                action="integrations.service_account.revoke",
                resource_type="service_account",
                resource_id=service_account_id,
                outcome="success",
                actor_id=actor_id,
                details={"revoked_tokens": revoked_tokens},
            )
        return revoked_tokens

    def authenticate_api_token(self, raw_token: str) -> Tuple[ServiceAccount, ApiToken]:
        t_hash = hash_token(raw_token, pepper=self.session_pepper)
        tok = self.api_tokens_by_hash.get(t_hash)
        if not tok or tok.revoked:
            raise AuthenticationFailure("Token de API inválido ou revogado.")
        if tok.expires_at and datetime.now(timezone.utc) >= tok.expires_at:
            raise AuthenticationFailure("Token de API expirado.")
        svc = self.service_accounts.get(tok.service_account_id)
        if not svc or not svc.active:
            raise AuthenticationFailure("Conta de serviço desativada.")
        if not verify_token_hash(raw_token, tok.token_hash, pepper=self.session_pepper):
            raise AuthenticationFailure("Token inválido.")
        now = datetime.now(timezone.utc)
        if self._backend is not None:
            from open_notebook.database.state_store import to_record_id

            # Atualização parcial atômica: nunca regrava escopos/revoked a partir de leitura antiga
            # (evita lost update concorrente com update/revoke do token ou da conta de serviço).
            updated_rows = self._backend.query(
                "UPDATE $rid SET last_used_at = $now WHERE revoked = false RETURN AFTER;",
                {"rid": to_record_id("api_token", tok.id), "now": now},
            )
            if not updated_rows:
                raise AuthenticationFailure("Token de API inválido ou revogado.")
            fresh_tok = self.api_tokens_by_hash.get(t_hash)
            if not fresh_tok or fresh_tok.revoked:
                raise AuthenticationFailure("Token de API inválido ou revogado.")
            if fresh_tok.expires_at and now >= fresh_tok.expires_at:
                raise AuthenticationFailure("Token de API expirado.")
            fresh_svc = self.service_accounts.get(fresh_tok.service_account_id)
            if not fresh_svc or not fresh_svc.active:
                raise AuthenticationFailure("Conta de serviço desativada.")
            return fresh_svc, fresh_tok
        tok.last_used_at = now
        self.api_tokens_by_hash[t_hash] = tok
        return svc, tok
