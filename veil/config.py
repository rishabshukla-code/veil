"""Runtime configuration, read from environment variables (and an optional .env file).

  VEIL_ENV            dev (default) | production. Production refuses to start without API keys.
  VEIL_DATA_DIR       where the approval DB and audit logs live (default ./runs)
  VEIL_POLICY         path to the policy YAML (default veil/policies.yaml)
  VEIL_API_KEYS       comma-separated  name:role:key  entries; roles are operator | approver | admin
  VEIL_APPROVAL_TTL   seconds a parked action waits for a human before it expires (default 3600)
  VEIL_MAX_ARG_BYTES  largest tool-call argument payload accepted (default 65536)
  VEIL_LOG_LEVEL      INFO (default), DEBUG, WARNING ...
  HOST / PORT         dashboard bind address (default 127.0.0.1:8000)
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROLES = ("operator", "approver", "admin")  # each role includes the ones before it


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Principal:
    name: str
    role: str

    def can(self, role: str) -> bool:
        return ROLES.index(self.role) >= ROLES.index(role)


@dataclass(frozen=True)
class Settings:
    env: str
    data_dir: Path
    policy_path: Path
    approval_ttl: int
    max_arg_bytes: int
    log_level: str
    host: str
    port: int
    _keys: dict = field(default_factory=dict, repr=False)  # sha256(key) -> Principal

    @property
    def production(self) -> bool:
        return self.env == "production"

    @property
    def auth_enabled(self) -> bool:
        return bool(self._keys)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "veil.db"

    @property
    def audit_dir(self) -> Path:
        return self.data_dir

    def authenticate(self, key: str | None) -> Principal | None:
        if not key:
            return None
        digest = hashlib.sha256(key.encode()).hexdigest()
        for known, principal in self._keys.items():
            if hmac.compare_digest(known, digest):
                return principal
        return None


def _load_dotenv(path: Path) -> None:
    """Minimal .env support: KEY=VALUE lines; real environment variables win."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _parse_keys(raw: str) -> dict:
    keys = {}
    for entry in filter(None, (e.strip() for e in raw.split(","))):
        parts = entry.split(":", 2)
        if len(parts) != 3 or parts[1] not in ROLES or len(parts[2]) < 16:
            raise ConfigError(f"bad VEIL_API_KEYS entry for '{parts[0]}': use name:role:key, "
                              f"role in {ROLES}, key at least 16 characters")
        name, role, key = parts
        keys[hashlib.sha256(key.encode()).hexdigest()] = Principal(name, role)
    return keys


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    _load_dotenv(ROOT / ".env")
    env = os.environ.get("VEIL_ENV", "dev").lower()
    if env not in ("dev", "production"):
        raise ConfigError("VEIL_ENV must be dev or production")
    s = Settings(
        env=env,
        data_dir=Path(os.environ.get("VEIL_DATA_DIR", ROOT / "runs")).resolve(),
        policy_path=Path(os.environ.get("VEIL_POLICY", ROOT / "veil" / "policies.yaml")).resolve(),
        approval_ttl=int(os.environ.get("VEIL_APPROVAL_TTL", 3600)),
        max_arg_bytes=int(os.environ.get("VEIL_MAX_ARG_BYTES", 65536)),
        log_level=os.environ.get("VEIL_LOG_LEVEL", "INFO").upper(),
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", 8000)),
        _keys=_parse_keys(os.environ.get("VEIL_API_KEYS", "")),
    )
    if s.production and not s.auth_enabled:
        raise ConfigError("VEIL_ENV=production requires VEIL_API_KEYS: refusing to start without authentication")
    s.data_dir.mkdir(parents=True, exist_ok=True)
    return s
