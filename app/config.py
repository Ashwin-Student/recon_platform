from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    database_url: str = "postgresql://recon_user:recon_pass@db:5432/recon_db"
    default_rate_limit: int = 10

    class Config:
        env_file = ".env"

settings = Settings()
