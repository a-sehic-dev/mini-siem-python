#!/usr/bin/env python3
"""Build an isolated demo log for screenshots. Does not touch security.db next to mini_siem.py."""

import os
import random
import shutil
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.abspath(__file__))
DEMO_DIR = os.path.join(ROOT, "demo_run")
LOG_PATH = os.path.join(DEMO_DIR, "demo_auth.log")

# RFC 5737 documentation ranges only.
DAY = datetime(2026, 12, 27, 8, 0, 0)


def linija(t, nivo, tekst, ip):
    return f"{t.strftime('%Y-%m-%d %H:%M:%S')} {nivo}: {tekst} sa IP {ip}"


def burst_blok(start, ip, n, korisnik):
    linije = []
    t = start
    for i in range(n):
        nivo = "WARNING" if i % 3 else ("ERROR" if i % 2 else "CRITICAL")
        linije.append(
            linija(
                t,
                nivo,
                f"Failed password for {korisnik} pokusaj {i + 1}/{n}",
                ip,
            )
        )
        t += timedelta(seconds=random.randint(4, 12))
    return linije


def main():
    random.seed(27)
    os.makedirs(DEMO_DIR, exist_ok=True)
    linije = []

    # Agresivni izvori: kratak prozor, 15–25 pokusaja -> vise burst prozora + Critical.
    linije.extend(burst_blok(DAY.replace(hour=9, minute=12), "203.0.113.10", 22, "root"))
    linije.extend(burst_blok(DAY.replace(hour=11, minute=4), "198.51.100.44", 18, "admin"))
    linije.extend(burst_blok(DAY.replace(hour=14, minute=41), "203.0.113.77", 16, "ubuntu"))

    # Sporadicni skeneri: 2–4 pokusaja -> Suspicious.
    sporadic = [
        (DAY.replace(hour=10, minute=3), "192.0.2.15", 3, "oracle"),
        (DAY.replace(hour=13, minute=20), "192.0.2.88", 2, "test"),
        (DAY.replace(hour=16, minute=8), "198.51.100.19", 4, "guest"),
    ]
    for start, ip, n, user in sporadic:
        t = start
        for i in range(n):
            linije.append(
                linija(t, "WARNING", f"Invalid user {user} pokusaj {i + 1}", ip)
            )
            t += timedelta(minutes=8, seconds=20)

    # Rijetke greske: 1 pokusaj -> Monitored.
    for t, ip, user in (
        (DAY.replace(hour=8, minute=44, second=11), "192.0.2.201", "backup"),
        (DAY.replace(hour=12, minute=17, second=3), "203.0.113.200", "nagios"),
        (DAY.replace(hour=17, minute=55, second=40), "198.51.100.250", "deploy"),
    ):
        linije.append(linija(t, "WARNING", f"Failed password for {user}", ip))

    # Sum: uspjesne prijave i servisni INFO (ne ulaze u incidente).
    info_ip = ["192.0.2.4", "192.0.2.5", "198.51.100.2"]
    t = DAY.replace(hour=8, minute=5)
    while len(linije) < 135:
        ip = random.choice(info_ip)
        linije.append(
            f"{t.strftime('%Y-%m-%d %H:%M:%S')} INFO: Accepted publickey for sedin sa IP {ip} session {len(linije)}"
        )
        t += timedelta(minutes=random.randint(2, 7), seconds=random.randint(0, 50))

    linije.sort()
    with open(LOG_PATH, "w", encoding="utf-8") as handle:
        handle.write("\n".join(linije) + "\n")

    src = os.path.join(ROOT, "mini_siem.py")
    dst = os.path.join(DEMO_DIR, "mini_siem.py")
    shutil.copy2(src, dst)
    print(f"[*] Linija: {len(linije)}")
    print(f"[*] Log: {LOG_PATH}")
    print(f"[*] Kopija agenta: {dst}")
    print("[*] Dalje: python demo_run/mini_siem.py --report")


if __name__ == "__main__":
    main()
