"""Raportare: CSV, JSON, statistici NumPy și două grafice."""
import csv
import json
import time

import numpy as np
import matplotlib
matplotlib.use("Agg")  # salvăm în fișier, fără fereastră
import matplotlib.pyplot as plt

COLORS = {"CRITIC": "darkred", "RIDICAT": "orangered", "MEDIU": "gold"}


def save_csv(attackers, filename="security_report.csv"):
    with open(filename, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["ip", "failed_attempts", "max_in_window", "severity", "users"])
        for a in attackers:
            writer.writerow([a["ip"], a["failed_attempts"], a["max_in_window"],
                             a["severity"], " ".join(a["users"])])


def count_users(events):
    """Dicționar {utilizator: număr de încercări eșuate}."""
    totals = {}
    for event in events:
        if event["status"] == "FAILED_LOGIN":
            totals[event["user"]] = totals.get(event["user"], 0) + 1
    return totals


def save_json(attackers, events, filename="report.json"):
    attempts_array = np.array([a["failed_attempts"] for a in attackers])
    avg_attempts = round(float(np.mean(attempts_array)), 2) if len(attempts_array) > 0 else 0.0

    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total_events": len(events),
        "average_attempts_per_attacker": avg_attempts,
        "failed_per_user": count_users(events),
        "attackers": attackers,
    }
    with open(filename, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)


def save_ip_chart(attackers, filename="atacuri_ip.png"):
    top = attackers[:10]
    plt.figure(figsize=(9, 5))
    plt.bar([a["ip"] for a in top], [a["failed_attempts"] for a in top],
            color=[COLORS[a["severity"]] for a in top])
    for position, a in enumerate(top):
        plt.text(position, a["failed_attempts"], a["severity"], ha="center", va="bottom")
    plt.title("Top IP-uri atacatoare")
    plt.ylabel("Încercări eșuate")
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    plt.savefig(filename)
    plt.close()


def save_hour_chart(events, filename="atacuri_pe_ora.png"):
    hours = [0] * 24
    for event in events:
        if event["status"] == "FAILED_LOGIN":
            hours[time.localtime(event["time"]).tm_hour] += 1
    plt.figure(figsize=(9, 5))
    plt.bar(range(24), hours, color="steelblue")
    plt.title("Încercări eșuate pe ore")
    plt.xlabel("Ora din zi")
    plt.ylabel("Număr")
    plt.xticks(range(24))
    plt.tight_layout()
    plt.savefig(filename)
    plt.close()


def save_all(attackers, events):
    save_csv(attackers)
    save_json(attackers, events)
    save_hour_chart(events)
    if attackers:
        save_ip_chart(attackers)
