
from pathlib import Path

from src.connectors.wazuh_indexer_client import WazuhIndexerClient


def load_env():
    config = {}

    for line in Path(".env").read_text().splitlines():
        line = line.strip()

        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            config[key.strip()] = value.strip()

    return config


def nested(data, *keys):
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def main():
    config = load_env()

    with WazuhIndexerClient(
        base_url=config["WAZUH_INDEXER_URL"],
        username=config["WAZUH_INDEXER_USER"],
        password=config["WAZUH_INDEXER_PASSWORD"],
        verify=config["WAZUH_INDEXER_CA_BUNDLE"],
        timeout=20,
    ) as client:

        print("=== MUESTRA REAL: ALERTAS ===")
        alerts = list(client.iter_alerts(page_size=5))

        print("Documentos:", len(alerts))
        print("IDs únicos:", len({item["_id"] for item in alerts}))

        for item in alerts:
            source = item["_source"]
            print({
                "id": item["_id"],
                "timestamp": source.get("@timestamp"),
                "agent_id": nested(source, "agent", "id"),
                "rule_id": nested(source, "rule", "id"),
                "rule_level": nested(source, "rule", "level"),
            })

        print("\n=== MUESTRA REAL: VULNERABILIDADES ===")
        vulnerabilities = list(
            client.iter_vulnerabilities(page_size=5)
        )

        print("Documentos:", len(vulnerabilities))
        print(
            "IDs únicos:",
            len({item["_id"] for item in vulnerabilities}),
        )

        for item in vulnerabilities:
            source = item["_source"]
            print({
                "id": item["_id"],
                "agent_id": nested(source, "agent", "id"),
                "package": nested(source, "package", "name"),
                "cve": nested(source, "vulnerability", "id"),
                "severity": nested(source, "vulnerability", "severity"),
                "cvss": nested(source, "vulnerability", "score", "base"),
                "under_evaluation": nested(
                    source, "vulnerability", "under_evaluation"
                ),
            })


if __name__ == "__main__":
    main()
