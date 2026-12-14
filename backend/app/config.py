from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file="/etc/sms-app/env", extra="ignore")

    database_url: str = "postgresql://smsapp:smsapp@127.0.0.1:5432/sms"
    initial_admin_user: str = "admin"
    initial_admin_password: str = "admin1234"
    session_cookie_name: str = "sms_session"
    session_ttl_hours: int = 24 * 14
    smtp_host: str = "127.0.0.1"
    smtp_port: int = 25
    spool_base_dir: str = "/var/spool"
    agent_enrollment_token: str = ""
    notification_encryption_key: str = ""
    sms_encryption_key: str = ""
    public_base_url: str = ""


settings = Settings()
