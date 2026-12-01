"""Runtime configuration for MemGuard Phase 1."""

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or defaults."""

    model_config = SettingsConfigDict(env_prefix="MEMGUARD_", env_file=".env", extra="ignore")

    data_dir: Path = Path("./data/runtime")
    sqlite_path: Path = Path("./data/runtime/memguard.db")
    chroma_dir: Path = Path("./data/runtime/chroma")
    archive_dir: Path = Path("./data/runtime/archive")
    embedding_model: str = "all-MiniLM-L6-v2"
    use_mock_embedder: bool = False
    max_file_bytes: int = 5 * 1024 * 1024
    chunk_size: int = 500
    chunk_overlap: int = 75
    host: str = "127.0.0.1"
    port: int = 8000
    default_collection: str = "default"
    default_uploader: str = "local-operator"

    def ensure_dirs(self) -> None:
        """Create required runtime directories if missing."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        self.chroma_dir.mkdir(parents=True, exist_ok=True)
        self.archive_dir.mkdir(parents=True, exist_ok=True)
