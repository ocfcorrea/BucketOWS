"""Serviço de Autenticação, Sessões, Recuperação, Preparação Google OIDC e MFA TOTP."""

from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlencode

import pyotp

from open_notebook.auth.models import (
    ApiToken,
    AuthProviderType,
    GoogleAuthSettings,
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
from open_notebook.auth.rbac import PolicyDecisionPoint
from open_notebook.security.audit import AuditLogger
from open_notebook.security.crypto import SecretCipher, hash_token, verify_token_hash
from open_notebook.security.headers import LoginRateLimiter
from open_notebook.security.passwords import PasswordService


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
    ) -> None:
        self.pdp = pdp
        self.audit = audit
        self.cipher = cipher
        self.session_pepper = session_pepper
        self.idle_timeout_minutes = idle_timeout_minutes
        self.absolute_timeout_hours = absolute_timeout_hours
        self.passwords = PasswordService()
        self.rate_limiter = LoginRateLimiter()
        self.totp = TOTPManager(cipher)
        self.google_settings = GoogleAuthSettings()
        self.google_oidc = GoogleOIDCPreparation(self.google_settings)

        self.users: Dict[str, User] = {}
        self.users_by_username: Dict[str, str] = {}
        self.credentials_by_user: Dict[str, UserCredential] = {}
        self.identities: Dict[str, UserIdentity] = {}
        self.sessions_by_hash: Dict[str, UserSession] = {}
        self.recovery_tokens_by_hash: Dict[str, RecoveryToken] = {}
        self.service_accounts: Dict[str, ServiceAccount] = {}
        self.api_tokens_by_hash: Dict[str, ApiToken] = {}
        self._bootstrap_completed = False

    def has_superadmin(self) -> bool:
        return any(
            self.pdp.is_superadmin(uid) and user.status == UserStatus.ACTIVE
            for uid, user in self.users.items()
        )

    def bootstrap_superadmin(
        self,
        *,
        username: str,
        full_name: str,
        password: str,
        email: Optional[str] = None,
    ) -> User:
        """Cria o primeiro superadministrador apenas uma única vez (Seção 11)."""
        if self._bootstrap_completed or self.has_superadmin():
            raise BootstrapUnavailableError(
                "Inicialização já concluída: já existe um superadministrador ativo."
            )
        user = self.create_user(
            username=username,
            full_name=full_name,
            password=password,
            email=email,
            actor_id=None,
            is_emergency_admin=True,
        )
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
        self._bootstrap_completed = True
        self.audit.record(
            action="auth.bootstrap_superadmin",
            resource_type="user",
            resource_id=user.id,
            outcome="success",
            actor_id=user.id,
            actor_username=user.username,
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
        if norm_username in self.users_by_username:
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
        self.users_by_username[norm_username] = user.id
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

        user_id = self.users_by_username.get(norm_username)
        user = self.users.get(user_id) if user_id else None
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

        self.rate_limiter.record_success(norm_username, source_ip)
        raw_token, session = self._create_session(
            user=user, source_ip=source_ip, user_agent=user_agent
        )
        user.last_login_at = datetime.now(timezone.utc)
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
            session.revoked = True
            session.revoked_reason = "absolute_expiration"
            raise AuthenticationFailure("Sessão expirada.")

        idle_limit = timedelta(minutes=session.idle_timeout_minutes)
        if now - session.last_activity_at >= idle_limit:
            session.revoked = True
            session.revoked_reason = "idle_timeout"
            raise AuthenticationFailure("Sessão expirada por inatividade.")

        user = self.users.get(session.user_id)
        if not user or user.status != UserStatus.ACTIVE:
            session.revoked = True
            session.revoked_reason = "user_inactive"
            raise AuthenticationFailure("Conta indisponível.")

        session.last_activity_at = now
        return user, session

    def rotate_session(
        self, raw_token: str, *, source_ip: str = "127.0.0.1", user_agent: str = "unknown"
    ) -> Tuple[str, UserSession]:
        user, old = self.authenticate_session(raw_token)
        old.revoked = True
        old.revoked_reason = "rotated"
        return self._create_session(user=user, source_ip=source_ip, user_agent=user_agent)

    def revoke_session_by_id(self, user_id: str, session_id: str, actor_id: str) -> bool:
        for sess in self.sessions_by_hash.values():
            if sess.id == session_id and sess.user_id == user_id:
                sess.revoked = True
                sess.revoked_reason = "manual_revoke"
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
        count = 0
        for sess in self.sessions_by_hash.values():
            if sess.user_id == user_id and not sess.revoked:
                sess.revoked = True
                sess.revoked_reason = reason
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

    def set_user_status(
        self, target_user_id: str, new_status: UserStatus, *, actor_id: str
    ) -> User:
        user = self.users.get(target_user_id)
        if not user:
            raise KeyError("Usuário não encontrado.")

        # Impedir desativação ou bloqueio do último superadministrador ativo
        if new_status != UserStatus.ACTIVE and self.pdp.is_superadmin(target_user_id):
            active_supers = [
                uid
                for uid, u in self.users.items()
                if u.status == UserStatus.ACTIVE and self.pdp.is_superadmin(uid)
            ]
            if len(active_supers) <= 1 and target_user_id in active_supers:
                raise ValueError(
                    "Operação bloqueada: não é permitido desativar o último superadministrador."
                )

        user.status = new_status
        if new_status != UserStatus.ACTIVE:
            self.revoke_all_user_sessions(
                target_user_id, reason=f"status_{new_status.value}", actor_id=actor_id
            )
        self.audit.record(
            action="users.status.change",
            resource_type="user",
            resource_id=target_user_id,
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

        self.passwords.validate_policy(
            new_password,
            username=user.username,
            extra_forbidden=[user.full_name, user.email or ""],
        )
        cred.password_hash = self.passwords.hash_password(new_password)
        cred.updated_at = datetime.now(timezone.utc)
        user.password_changed_at = datetime.now(timezone.utc)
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
        self, *, target_user_id: str, created_by: str, ttl_minutes: int = 30
    ) -> str:
        if target_user_id not in self.users:
            raise KeyError("Usuário não encontrado.")
        raw = secrets.token_urlsafe(32)
        t_hash = hash_token(raw, pepper=self.session_pepper)
        rec = RecoveryToken(
            user_id=target_user_id,
            token_hash=t_hash,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes),
            created_by=created_by,
        )
        self.recovery_tokens_by_hash[t_hash] = rec
        self.audit.record(
            action="auth.recovery_token.create",
            resource_type="user",
            resource_id=target_user_id,
            outcome="success",
            actor_id=created_by,
        )
        return raw

    def consume_recovery_token(self, *, raw_token: str, new_password: str) -> None:
        t_hash = hash_token(raw_token, pepper=self.session_pepper)
        rec = self.recovery_tokens_by_hash.get(t_hash)
        now = datetime.now(timezone.utc)
        if not rec or rec.used or now >= rec.expires_at:
            raise AuthenticationFailure("Token de recuperação inválido ou expirado.")
        rec.used = True
        self.change_password(
            user_id=rec.user_id,
            new_password=new_password,
            actor_id=rec.user_id,
            admin_override=True,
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
        raw_token, session = self._create_session(
            user=user, source_ip=source_ip, user_agent=user_agent
        )
        return user, raw_token, session

    def create_service_token(
        self,
        *,
        name: str,
        scopes: set[str],
        library_ids: set[str],
        created_by: str,
        expires_days: int = 90,
    ) -> Tuple[ServiceAccount, str, ApiToken]:
        svc = ServiceAccount(
            name=name,
            scopes=set(scopes),
            library_ids=set(library_ids),
            created_by=created_by,
        )
        self.service_accounts[svc.id] = svc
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
        self.api_tokens_by_hash[t_hash] = tok
        self.audit.record(
            action="integrations.api_token.create",
            resource_type="service_account",
            resource_id=svc.id,
            outcome="success",
            actor_id=created_by,
        )
        return svc, raw, tok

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
        tok.last_used_at = datetime.now(timezone.utc)
        return svc, tok
