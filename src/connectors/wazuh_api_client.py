from typing import Any, Iterator

import requests


class WazuhAPIClient:
    """Cliente de lectura para Wazuh API."""

    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        verify: str | bool = True,
        timeout: int = 15,
        session: requests.Session | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.timeout = timeout

        self.session = session or requests.Session()
        self.session.verify = verify

        self._authenticated = False

    def authenticate(self) -> None:
        """Obtiene un JWT y lo configura en la sesión."""

        response = self.session.post(
            f"{self.base_url}/security/user/authenticate",
            auth=(self.username, self.password),
            timeout=self.timeout,
        )
        response.raise_for_status()

        try:
            token = response.json()["data"]["token"]
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(
                "La respuesta de autenticación no contiene un JWT válido."
            ) from error

        if not isinstance(token, str) or not token.strip():
            raise ValueError("Wazuh API devolvió un JWT vacío o inválido.")

        self.session.headers.update({
            "Authorization": f"Bearer {token}"
        })
        self._authenticated = True

    def _get(self, endpoint: str, params: dict | None = None) -> dict:
        """Realiza una petición GET y renueva el JWT una vez ante HTTP 401."""

        if not self._authenticated:
            self.authenticate()

        url = f"{self.base_url}/{endpoint.lstrip('/')}"

        response = self.session.get(
            url,
            params=params,
            timeout=self.timeout,
        )

        if response.status_code == 401:
            self._authenticated = False
            self.authenticate()

            response = self.session.get(
                url,
                params=params,
                timeout=self.timeout,
            )

        response.raise_for_status()

        try:
            payload = response.json()
        except ValueError as error:
            raise ValueError(
                "Wazuh API devolvió una respuesta JSON inválida."
            ) from error

        if not isinstance(payload, dict):
            raise ValueError("La respuesta de Wazuh API no es un objeto JSON.")

        return payload

    @staticmethod
    def _extract_items(payload: dict) -> tuple[list[dict], int | None]:
        """Extrae affected_items y total_affected_items."""

        data = payload.get("data")

        if not isinstance(data, dict):
            raise ValueError("La respuesta no contiene un objeto data válido.")

        items = data.get("affected_items")

        if not isinstance(items, list):
            raise ValueError("La respuesta no contiene affected_items válido.")

        total = data.get("total_affected_items")

        if total is not None:
            try:
                total = int(total)
            except (TypeError, ValueError) as error:
                raise ValueError(
                    "total_affected_items no es un entero válido."
                ) from error

        return items, total

    def get_agents(self, limit: int = 500, offset: int = 0) -> list[dict]:
        """Obtiene una página de agentes."""

        payload = self._get(
            "/agents",
            params={"limit": limit, "offset": offset},
        )
        items, _ = self._extract_items(payload)
        return items

    def get_sca_policies(
        self,
        agent_id: str,
        limit: int = 500,
        offset: int = 0,
    ) -> list[dict]:
        """Obtiene las políticas SCA de un agente."""

        payload = self._get(
            f"/sca/{agent_id}",
            params={"limit": limit, "offset": offset},
        )
        items, _ = self._extract_items(payload)
        return items

    def get_sca_checks(
        self,
        agent_id: str,
        policy_id: str,
        limit: int = 500,
        offset: int = 0,
    ) -> list[dict]:
        """Obtiene una página de controles SCA."""

        payload = self._get(
            f"/sca/{agent_id}/checks/{policy_id}",
            params={"limit": limit, "offset": offset},
        )
        items, _ = self._extract_items(payload)
        return items

    def iter_sca_checks(
        self,
        agent_id: str,
        policy_id: str,
        page_size: int = 500,
    ) -> Iterator[dict]:
        """Itera todos los controles SCA usando limit y offset."""

        if page_size < 1:
            raise ValueError("page_size debe ser mayor que cero.")

        offset = 0

        while True:
            payload = self._get(
                f"/sca/{agent_id}/checks/{policy_id}",
                params={"limit": page_size, "offset": offset},
            )

            items, total = self._extract_items(payload)

            for item in items:
                yield item

            if not items:
                break

            offset += len(items)

            if total is not None and offset >= total:
                break

            if len(items) < page_size:
                break

    def close(self) -> None:
        """Cierra la sesión HTTP."""

        self.session.close()

    def __enter__(self) -> "WazuhAPIClient":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
