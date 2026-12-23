from typing import Any
import uuid

import hvac

from app.core.config import get_settings


class VaultClient:
    """
    Secrets adapter for HashiCorp Vault (KV v2).
    Stores customer SSH/DB credentials outside PostgreSQL and returns opaque vault_ref paths.
    """

    def __init__(self, url: str | None = None, token: str | None = None, mount_point: str | None = None):
        settings = get_settings()
        self.url = url or settings.vault_addr
        self.token = token or settings.vault_token
        self.mount_point = mount_point or settings.vault_mount_point
        self._client = hvac.Client(url=self.url, token=self.token)

    def store_connection_secret(self, org_id: str, secret_data: dict[str, Any]) -> str:
        secret_id = str(uuid.uuid4())
        path = f"tenants/{org_id}/connections/{secret_id}"
        self._client.secrets.kv.v2.create_or_update_secret(
            path=path,
            secret=secret_data,
            mount_point=self.mount_point,
        )
        return f"vault://{self.mount_point}/{path}"

    def read_connection_secret(self, vault_ref: str) -> dict[str, Any]:
        prefix = f"vault://{self.mount_point}/"
        if not vault_ref.startswith(prefix):
            raise ValueError("Invalid vault reference format")
        path = vault_ref[len(prefix):]
        response = self._client.secrets.kv.v2.read_secret_version(
            path=path,
            mount_point=self.mount_point,
        )
        return response["data"]["data"]

    def delete_connection_secret(self, vault_ref: str) -> None:
        prefix = f"vault://{self.mount_point}/"
        if not vault_ref.startswith(prefix):
            raise ValueError("Invalid vault reference format")
        path = vault_ref[len(prefix):]
        self._client.secrets.kv.v2.delete_metadata_and_all_versions(
            path=path,
            mount_point=self.mount_point,
        )
