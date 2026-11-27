"""Pipeline inicial de integraci?n Wazuh -> hallazgos -> scoring -> CSV."""
import csv
import json
import os
from pathlib import Path

from src.connectors.wazuh_api_client import WazuhAPIClient
from src.connectors.wazuh_indexer_client import WazuhIndexerClient
from src.prioritization.scoring_engine import FindingType, compute_score
from src.prioritization.feature_extractor import (
    severity_from_rule_level,
    severity_from_cvss,
    criticality_from_inventory,
    exposure_from_inventory,
    exploitability_from_evidence,
)


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "results" / "findings.csv"


def load_env():
    config = {}
    for line in (ROOT / ".env").read_text().splitlines():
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


def load_assets():
    with (ROOT / "config" / "assets.csv").open(
        encoding="utf-8-sig", newline=""
    ) as file:
        return {
            row["wazuh_agent_id"]: row
            for row in csv.DictReader(file)
        }


def classify_alert(source):
    groups = nested(source, "rule", "groups") or []
    groups = {str(group).lower() for group in groups}
    path = nested(source, "syscheck", "path")

    # Orden de precedencia definido en docs/taxonomia.md.
    if path or groups.intersection({"syscheck", "syscheck_file"}):
        return "C3"
    if groups.intersection({
        "authentication_failed", "authentication_success",
        "sshd", "pam", "win_authentication_failed", "sudo",
    }):
        return "C2"
    if groups.intersection({
        "suricata", "ids", "firewall", "web", "attack",
    }):
        return "C1"
    if groups.intersection({"rootcheck", "malware", "virustotal"}):
        return "C4"
    return "no_clasificado"


def asset_factors(agent_id, assets):
    asset = assets.get(str(agent_id))
    if not asset:
        return None, None, None

    criticality = int(asset["criticality"]) if asset.get("criticality") else None
    return (
        asset.get("asset_id"),
        criticality_from_inventory(criticality),
        exposure_from_inventory(asset.get("exposure")),
    )


def make_finding(
    finding_id, finding_type, category, agent_id, asset_id,
    title, severity, criticality, exposure,
    source_index, source_document_id, extra=None,
):
    if finding_type == FindingType.ALERT:
        exploitability = None
        frequency = None
    elif finding_type == FindingType.VULNERABILITY:
        exploitability = exploitability_from_evidence(None)
        frequency = None
    else:
        exploitability = None
        frequency = None

    factors = {
        "severity": severity,
        "criticality": criticality,
        "exposure": exposure,
        "frequency": frequency,
        "exploitability": exploitability,
    }

    result = compute_score(finding_type, factors)

    return {
        "finding_id": finding_id,
        "finding_type": finding_type.value,
        "category": category,
        "agent_id": str(agent_id or ""),
        "asset_id": asset_id or "",
        "title": str(title or "Sin t?tulo")[:300],
        "severity": severity,
        "criticality": criticality,
        "exposure": exposure,
        "risk_score": result.risk,
        "priority": result.priority,
        "scoring_status": result.status.value,
        "factors_used": json.dumps(result.factor_values, ensure_ascii=False),
        "excluded_factors": json.dumps(result.excluded, ensure_ascii=False),
        "flags": json.dumps(result.flags, ensure_ascii=False),
        "source_index": source_index,
        "source_document_id": str(source_document_id or finding_id),
        "extra": json.dumps(extra or {}, ensure_ascii=False, default=str),
    }


def main():
    config = load_env()
    assets = load_assets()
    findings = []

    required = [
        "WAZUH_SERVER_URL", "WAZUH_SERVER_USER",
        "WAZUH_SERVER_PASSWORD", "WAZUH_SERVER_CA_BUNDLE",
        "WAZUH_INDEXER_URL", "WAZUH_INDEXER_USER",
        "WAZUH_INDEXER_PASSWORD", "WAZUH_INDEXER_CA_BUNDLE",
    ]
    missing = [key for key in required if not config.get(key)]
    if missing:
        raise RuntimeError("Faltan variables en .env: " + ", ".join(missing))

    print("Consultando Wazuh Indexer...")

    with WazuhIndexerClient(
        base_url=config["WAZUH_INDEXER_URL"],
        username=config["WAZUH_INDEXER_USER"],
        password=config["WAZUH_INDEXER_PASSWORD"],
        verify=config["WAZUH_INDEXER_CA_BUNDLE"],
        timeout=30,
    ) as indexer:

        for document in indexer.iter_alerts(page_size=200):
            source = document["_source"]

            # SCA y cambios de vulnerabilidades tienen fuentes actuales propias.
            alert_groups = nested(source, "rule", "groups") or []
            normalized_groups = {str(g).lower() for g in alert_groups}
            if normalized_groups.intersection({"sca", "vulnerability-detector"}):
                continue
            agent_id = nested(source, "agent", "id")
            asset_id, criticality, exposure = asset_factors(agent_id, assets)
            level = nested(source, "rule", "level")

            try:
                severity = severity_from_rule_level(
                    int(level) if level is not None else None
                )
            except (ValueError, TypeError):
                severity = None

            rule_description = nested(source, "rule", "description")
            category = classify_alert(source)

            findings.append(make_finding(
                finding_id="alert-" + str(document["_id"]),
                finding_type=FindingType.ALERT,
                category=category,
                agent_id=agent_id,
                asset_id=asset_id,
                title=rule_description or "Alerta Wazuh",
                severity=severity,
                criticality=criticality,
                exposure=exposure,
                source_index="wazuh-alerts-*",
                source_document_id=document["_id"],
                extra={
                    "timestamp": source.get("@timestamp"),
                    "rule_id": nested(source, "rule", "id"),
                    "rule_groups": nested(source, "rule", "groups"),
                    "rule_level": level,
                },
            ))

        print("Consultando vulnerabilidades...")

        for document in indexer.iter_vulnerabilities(page_size=200):
            source = document["_source"]
            agent_id = nested(source, "agent", "id")
            asset_id, criticality, exposure = asset_factors(agent_id, assets)

            cvss = nested(source, "vulnerability", "score", "base")
            try:
                severity = severity_from_cvss(
                    float(cvss) if cvss is not None else None
                )
            except (ValueError, TypeError):
                severity = None

            cve = nested(source, "vulnerability", "id")
            package = nested(source, "package", "name")
            title = f"{cve or 'Vulnerabilidad'} - {package or 'paquete desconocido'}"

            findings.append(make_finding(
                finding_id="vuln-" + str(document["_id"]),
                finding_type=FindingType.VULNERABILITY,
                category="C5",
                agent_id=agent_id,
                asset_id=asset_id,
                title=title,
                severity=severity,
                criticality=criticality,
                exposure=exposure,
                source_index="wazuh-states-vulnerabilities-*",
                source_document_id=document["_id"],
                extra={
                    "cve": cve,
                    "package": package,
                    "package_version": nested(source, "package", "version"),
                    "vulnerability_severity": nested(source, "vulnerability", "severity"),
                    "cvss_base": cvss,
                    "under_evaluation": nested(source, "vulnerability", "under_evaluation"),
                },
            ))

    print("Consultando controles SCA...")

    with WazuhAPIClient(
        base_url=config["WAZUH_SERVER_URL"],
        username=config["WAZUH_SERVER_USER"],
        password=config["WAZUH_SERVER_PASSWORD"],
        verify=config["WAZUH_SERVER_CA_BUNDLE"],
        timeout=30,
    ) as api:

        agents = api.get_agents(limit=500)

        for agent in agents:
            agent_id = str(agent.get("id", ""))
            policies = api.get_sca_policies(agent_id, limit=500)

            asset_id, criticality, exposure = asset_factors(agent_id, assets)

            for policy in policies:
                policy_id = policy.get("policy_id")
                if not policy_id:
                    continue

                for check in api.iter_sca_checks(
                    agent_id, str(policy_id), page_size=200
                ):
                    if str(check.get("result", "")).lower() != "failed":
                        continue

                    # La especificaci?n establece 0.5 provisional para SCA.
                    # No representa una severidad medida.
                    severity = 0.5

                    check_id = check.get("id", "unknown")
                    findings.append(make_finding(
                        finding_id=f"sca-{agent_id}-{policy_id}-{check_id}",
                        finding_type=FindingType.SCA,
                        category="C6",
                        agent_id=agent_id,
                        asset_id=asset_id,
                        title=check.get("title") or check.get("description"),
                        severity=severity,
                        criticality=criticality,
                        exposure=exposure,
                        source_index="wazuh-api-sca",
                        source_document_id=f"{agent_id}:{policy_id}:{check_id}",
                        extra={
                            "policy_id": policy_id,
                            "policy_name": policy.get("name"),
                            "check_id": check_id,
                            "result": check.get("result"),
                            "reason": check.get("reason"),
                            "remediation": check.get("remediation"),
                            "severity_is_provisional": True,
                        },
                    ))

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    columns = [
        "finding_id", "finding_type", "category", "agent_id", "asset_id",
        "title", "severity", "criticality", "exposure", "risk_score",
        "priority", "scoring_status", "factors_used", "excluded_factors",
        "flags", "source_index", "source_document_id", "extra",
    ]

    with OUTPUT.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(findings)

    print("\n=== RESULTADO DEL PIPELINE ===")
    print("Hallazgos exportados:", len(findings))
    print("Archivo:", OUTPUT)
    print("Estados:", {
        status: sum(1 for item in findings if item["scoring_status"] == status)
        for status in sorted({item["scoring_status"] for item in findings})
    })
    print("Categor?as:", {
        category: sum(1 for item in findings if item["category"] == category)
        for category in sorted({item["category"] for item in findings})
    })


if __name__ == "__main__":
    main()
