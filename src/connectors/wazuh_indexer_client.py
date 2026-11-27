
from typing import Iterator

import requests


class WazuhIndexerClient:
    """Cliente de lectura para Wazuh Indexer mediante OpenSearch."""

    ALERTS_INDEX = "wazuh-alerts-*"
    VULNERABILITIES_INDEX = "wazuh-states-vulnerabilities-*"

    ALERTS_SORT = [
        {"@timestamp": "desc"},
        {"id": "asc"},
    ]

    VULNERABILITIES_SORT = [
        {"vulnerability.detected_at": "desc"},
        {"vulnerability.id": "asc"},
        {"agent.id": "asc"},
        {"package.name": "asc"},
        {"package.version": "asc"},
    ]

    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        verify: str | bool = True,
        timeout: int = 20,
        session: requests.Session | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

        self.session = session if session is not None else requests.Session()
        self.session.verify = verify
        self.session.auth = (username, password)

    def _request_json(
        self,
        method: str,
        endpoint: str,
        **kwargs,
    ) -> dict:
        """Ejecuta una petición HTTP y valida su respuesta JSON."""

        response = self.session.request(
            method,
            f"{self.base_url}/{endpoint.lstrip('/')}",
            timeout=self.timeout,
            **kwargs,
        )
        response.raise_for_status()

        try:
            payload = response.json()
        except ValueError as error:
            raise ValueError(
                "Wazuh Indexer devolvió una respuesta JSON inválida."
            ) from error

        if not isinstance(payload, dict):
            raise ValueError(
                "La respuesta de Wazuh Indexer no es un objeto JSON."
            )

        return payload

    def open_point_in_time(
        self,
        index: str,
        keep_alive: str = "2m",
    ) -> str:
        """Abre un contexto PIT y devuelve su identificador."""

        payload = self._request_json(
            "POST",
            f"{index}/_search/point_in_time",
            params={"keep_alive": keep_alive},
        )

        pit_id = payload.get("pit_id")

        if not isinstance(pit_id, str) or not pit_id:
            raise ValueError(
                "Wazuh Indexer no devolvió un PIT ID válido."
            )

        return pit_id

    def close_point_in_time(self, pit_id: str) -> None:
        """Cierra explícitamente un contexto PIT."""

        if not pit_id:
            raise ValueError("El PIT ID no puede estar vacío.")

        self._request_json(
            "DELETE",
            "_search/point_in_time",
            json={"pit_id": [pit_id]},
        )

    def _iter_documents(
        self,
        index: str,
        sort_fields: list[dict],
        page_size: int = 500,
        keep_alive: str = "2m",
    ) -> Iterator[dict]:
        """Extrae documentos mediante PIT y search_after."""

        if page_size < 1:
            raise ValueError("page_size debe ser mayor que cero.")

        if not keep_alive:
            raise ValueError("keep_alive no puede estar vacío.")

        pit_id = self.open_point_in_time(index, keep_alive)
        search_after = None

        try:
            while True:
                body = {
                    "size": page_size,
                    "pit": {
                        "id": pit_id,
                        "keep_alive": keep_alive,
                    },
                    "sort": sort_fields,
                    "query": {"match_all": {}},
                }

                if search_after is not None:
                    body["search_after"] = search_after

                payload = self._request_json(
                    "POST",
                    "_search",
                    json=body,
                )

                # OpenSearch puede devolver un PIT ID actualizado.
                new_pit_id = payload.get("pit_id")
                if isinstance(new_pit_id, str) and new_pit_id:
                    pit_id = new_pit_id

                hits_container = payload.get("hits")

                if not isinstance(hits_container, dict):
                    raise ValueError(
                        "La respuesta no contiene un objeto hits válido."
                    )

                hits = hits_container.get("hits")

                if not isinstance(hits, list):
                    raise ValueError(
                        "La respuesta no contiene una lista de documentos."
                    )

                if not hits:
                    break

                for hit in hits:
                    if not isinstance(hit, dict):
                        raise ValueError(
                            "Indexer devolvió un documento inválido."
                        )

                    source = hit.get("_source")
                    cursor = hit.get("sort")

                    if not isinstance(source, dict):
                        raise ValueError(
                            "Un documento no contiene un _source válido."
                        )

                    if not isinstance(cursor, list) or not cursor:
                        raise ValueError(
                            "Un documento no contiene un cursor sort válido."
                        )

                    yield {
                        "_id": hit.get("_id"),
                        "_source": source,
                        "sort": cursor,
                    }

                search_after = hits[-1].get("sort")

                if not isinstance(search_after, list) or not search_after:
                    raise ValueError(
                        "No se pudo obtener el cursor search_after."
                    )

                if len(hits) < page_size:
                    break

        finally:
            # Intentar cerrar el PIT sin ocultar un error de extracción.
            try:
                self.close_point_in_time(pit_id)
            except requests.RequestException:
                pass

    def iter_alerts(
        self,
        page_size: int = 500,
        keep_alive: str = "2m",
    ) -> Iterator[dict]:
        """Itera las alertas de Wazuh."""

        yield from self._iter_documents(
            index=self.ALERTS_INDEX,
            sort_fields=self.ALERTS_SORT,
            page_size=page_size,
            keep_alive=keep_alive,
        )

    def iter_vulnerabilities(
        self,
        page_size: int = 500,
        keep_alive: str = "2m",
    ) -> Iterator[dict]:
        """Itera los registros de vulnerabilidades."""

        yield from self._iter_documents(
            index=self.VULNERABILITIES_INDEX,
            sort_fields=self.VULNERABILITIES_SORT,
            page_size=page_size,
            keep_alive=keep_alive,
        )

    def close(self) -> None:
        """Cierra la sesión HTTP."""

        self.session.close()

    def __enter__(self) -> "WazuhIndexerClient":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
