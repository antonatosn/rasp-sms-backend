from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file="/etc/sms-app/env", extra="ignore")

    database_url: str = "postgresql://smsapp:smsapp@127.0.0.1:5432/sms"
    initial_admin_user: str = "admin"
    initial_admin_password: str = ""
    session_cookie_name: str = "sms_session"
    session_ttl_hours: int = 24 * 14
    session_cookie_secure: bool | None = None
    session_cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    csrf_cookie_name: str = "XSRF-TOKEN"
    csrf_header_name: str = "X-XSRF-TOKEN"
    csrf_trusted_origins: str = ""
    smtp_host: str = "127.0.0.1"
    smtp_port: int = 25
    spool_base_dir: str = "/var/spool"
    agent_enrollment_token: str = ""
    notification_encryption_key: str = ""
    sms_encryption_key: str = ""
    public_base_url: str = ""
    db_pool_min_size: int = 1
    db_pool_max_size: int = 6
    db_pool_max_idle: float = 300.0
    app_version: str = "1.2.9"
    app_git_sha: str = ""

    def parsed_csrf_trusted_origins(self) -> tuple[str, ...]:
        origins: list[str] = []
        if self.public_base_url.strip():
            origins.append(self.public_base_url.strip())
        origins.extend(o.strip() for o in self.csrf_trusted_origins.split(",") if o.strip())
        return tuple(origins)


settings = Settings()
