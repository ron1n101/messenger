from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str
    jwt_secret: str
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    # Print every SQL query to the console (handy for debugging, noisy otherwise).
    db_echo: bool = False
    # Create the tables on startup (handy for dev and demos; tests turn it off).
    create_tables_on_startup: bool = True

    model_config = {"env_file": ".env"}


settings = Settings()
