import csv
from collections import Counter
from pathlib import Path

import matplotlib.pyplot as plt


ROOT = Path(__file__).resolve().parents[1]
CSV_PATH = ROOT / "results" / "findings.csv"
OUTPUT_DIR = ROOT / "results" / "figures"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def load_findings():
    with CSV_PATH.open(
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:
        return list(csv.DictReader(file))


def generate_category_chart(rows):
    categories = [
        "C1", "C2", "C3", "C4", "C5", "C6",
        "no_clasificado"
    ]

    counts = Counter(row["category"] for row in rows)
    values = [counts.get(category, 0) for category in categories]

    fig, ax = plt.subplots(figsize=(9, 5))

    bars = ax.bar(categories, values)

    ax.set_title("Distribuci?n de hallazgos por categor?a")
    ax.set_xlabel("Categor?a")
    ax.set_ylabel("N?mero de registros")
    ax.grid(axis="y", alpha=0.25)
    ax.set_axisbelow(True)

    ax.bar_label(bars, padding=3)

    fig.tight_layout()
    fig.savefig(
        OUTPUT_DIR / "hallazgos_por_categoria.png",
        dpi=300,
        bbox_inches="tight"
    )
    plt.close(fig)


def generate_priority_chart(rows):
    scored_rows = [
        row for row in rows
        if row["scoring_status"] == "scored"
    ]

    priorities = [
        "Revisar",
        "Atender pronto",
        "Atender inmediatamente"
    ]

    counts = Counter(row["priority"] for row in scored_rows)
    values = [counts.get(priority, 0) for priority in priorities]

    fig, ax = plt.subplots(figsize=(9, 5))

    bars = ax.bar(priorities, values)

    ax.set_title("Distribuci?n de hallazgos por prioridad")
    ax.set_xlabel("Prioridad")
    ax.set_ylabel("N?mero de registros")
    ax.grid(axis="y", alpha=0.25)
    ax.set_axisbelow(True)

    ax.bar_label(bars, padding=3)

    fig.tight_layout()
    fig.savefig(
        OUTPUT_DIR / "hallazgos_por_prioridad.png",
        dpi=300,
        bbox_inches="tight"
    )
    plt.close(fig)


def main():
    rows = load_findings()

    generate_category_chart(rows)
    generate_priority_chart(rows)

    print("Gr?ficas generadas correctamente:")
    print(OUTPUT_DIR / "hallazgos_por_categoria.png")
    print(OUTPUT_DIR / "hallazgos_por_prioridad.png")


if __name__ == "__main__":
    main()
