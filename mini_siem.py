import argparse
import html
import json
import os
import re
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone

# Fajlovi pored ove skripte, ne zavise od toga iz kog foldera je pokrenes.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "security.db")
ENV_FILE = os.path.join(BASE_DIR, ".env")
REPORT_FILE = os.path.join(BASE_DIR, "security_report.html")
IP_REGEX = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
NIVOI = ("CRITICAL", "ERROR", "WARNING")
ISO_TS = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
SYSLOG_TS = re.compile(
    r"(?P<ts>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)


def load_env_file():
    """Ucitaj .env pored skripte. Prave environment varijable imaju prednost."""
    if not os.path.isfile(ENV_FILE):
        return
    with open(ENV_FILE, "r", encoding="utf-8") as handle:
        for raw in handle:
            linija = raw.strip()
            if not linija or linija.startswith("#") or "=" not in linija:
                continue
            kljuc, _, vrijednost = linija.partition("=")
            kljuc = kljuc.strip()
            vrijednost = vrijednost.strip().strip('"').strip("'")
            if kljuc and kljuc not in os.environ:
                os.environ[kljuc] = vrijednost


def env_int(ime, podrazumijevano):
    raw = (os.getenv(ime) or "").strip()
    if not raw:
        return podrazumijevano
    try:
        vrijednost = int(raw)
    except ValueError:
        return podrazumijevano
    return vrijednost if vrijednost >= 1 else podrazumijevano


def alert_threshold():
    return env_int("ALERT_THRESHOLD", 2)


def burst_window_minutes():
    return env_int("BURST_WINDOW_MINUTES", 5)


def burst_threshold():
    return env_int("BURST_THRESHOLD", 5)


def telegram_podesen():
    token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
    chat_id = (os.getenv("TELEGRAM_CHAT_ID") or "").strip()
    return token, chat_id


def parse_timestamp(linija):
    """Vrati datetime ili None. Ne baca izuzetak — linija bez vremena i dalje ide u incidenti."""
    pogodaka = ISO_TS.search(linija)
    if pogodaka:
        raw = pogodaka.group("ts").replace("T", " ").rstrip("Z")
        raw = re.sub(r"[+-]\d{2}:?\d{2}$", "", raw)
        raw = raw.split(".")[0].strip()
        try:
            return datetime.strptime(raw, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
    syslog = SYSLOG_TS.search(linija)
    if syslog:
        try:
            dt = datetime.strptime(syslog.group("ts"), "%b %d %H:%M:%S")
            return dt.replace(year=datetime.now().year)
        except ValueError:
            return None
    return None


def init_db():
    """Pravi tabele i UNIQUE indeks. Indeks popravlja i staru bazu bez UNIQUE na opis."""
    conn = sqlite3.connect(DB_FILE)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS incidenti (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fajl TEXT,
                linija INTEGER,
                nivo TEXT,
                ip TEXT,
                opis TEXT UNIQUE
            )
            """
        )
        cursor.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_incidenti_opis ON incidenti(opis)"
        )
        kolone = [red[1] for red in cursor.execute("PRAGMA table_info(incidenti)")]
        if "vrijeme" not in kolone:
            cursor.execute("ALTER TABLE incidenti ADD COLUMN vrijeme TEXT")
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS alerti (
                ip TEXT PRIMARY KEY,
                zadnji_broj_napada INTEGER,
                vrijeme TEXT
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS burst_alerti (
                ip TEXT,
                prozor_kraj TEXT,
                broj_dogadjaja INTEGER,
                vrijeme_alarma TEXT,
                UNIQUE(ip, prozor_kraj)
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def odredi_nivo(linija):
    """CRITICAL ima prednost ako se vise reci pojavi u istom redu."""
    for nivo in NIVOI:
        if nivo in linija:
            return nivo
    return "UNKNOWN"


def log_fajlovi():
    """Logovi pored skripte i u samples/, bez ulaska u podfoldere dalje."""
    folderi = [BASE_DIR]
    samples = os.path.join(BASE_DIR, "samples")
    if os.path.isdir(samples):
        folderi.append(samples)
    vidjeni = set()
    for folder in folderi:
        for ime in sorted(os.listdir(folder)):
            if not (ime.endswith(".log") or ime.endswith(".bak")):
                continue
            putanja = os.path.join(folder, ime)
            if not os.path.isfile(putanja) or putanja in vidjeni:
                continue
            vidjeni.add(putanja)
            yield ime, putanja


def parse_and_ingest_logs():
    """Skenira .log/.bak pored skripte i upisuje incidente. Duplikati se preskacu."""
    init_db()
    conn = sqlite3.connect(DB_FILE)
    try:
        cursor = conn.cursor()
        novih_upisa = 0
        preskocenih_duplikata = 0

        for ime, putanja in log_fajlovi():
            with open(putanja, "r", encoding="utf-8") as f:
                for broj_linije, linija in enumerate(f, 1):
                    cista = linija.strip()
                    if not any(nivo in cista for nivo in NIVOI):
                        continue

                    pronalasci = re.findall(IP_REGEX, cista)
                    ip_adresa = pronalasci[0] if pronalasci else "N/A"
                    nivo = odredi_nivo(cista)
                    dt = parse_timestamp(cista)
                    vrijeme = dt.strftime("%Y-%m-%d %H:%M:%S") if dt else None

                    cursor.execute(
                        """
                        INSERT OR IGNORE INTO incidenti (fajl, linija, nivo, ip, opis, vrijeme)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (ime, broj_linije, nivo, ip_adresa, cista, vrijeme),
                    )
                    if cursor.rowcount > 0:
                        novih_upisa += 1
                    else:
                        preskocenih_duplikata += 1

        conn.commit()
        return novih_upisa, preskocenih_duplikata
    finally:
        conn.close()


def treba_alert(cursor, ip, broj_napada):
    red = cursor.execute(
        "SELECT zadnji_broj_napada FROM alerti WHERE ip = ?", (ip,)
    ).fetchone()
    if red is None:
        return True
    return broj_napada > red[0]


def zapisi_alert(cursor, ip, broj_napada):
    vrijeme = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cursor.execute(
        """
        INSERT INTO alerti (ip, zadnji_broj_napada, vrijeme)
        VALUES (?, ?, ?)
        ON CONFLICT(ip) DO UPDATE SET
            zadnji_broj_napada = excluded.zadnji_broj_napada,
            vrijeme = excluded.vrijeme
        """,
        (ip, broj_napada, vrijeme),
    )


def posalji_telegram(token, chat_id, tekst):
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    tijelo = urllib.parse.urlencode(
        {"chat_id": chat_id, "text": tekst}
    ).encode("utf-8")
    zahtjev = urllib.request.Request(url, data=tijelo, method="POST")
    with urllib.request.urlopen(zahtjev, timeout=10) as odgovor:
        podaci = json.loads(odgovor.read().decode("utf-8"))
    if not podaci.get("ok"):
        raise RuntimeError(podaci.get("description", "Telegram nije prihvatio poruku"))


def posalji_alert_poruku(poruka, dry_prefix):
    """Isti mehanizam: Telegram ako ima token, inace DRY-RUN. True = smije se upisati u bazu."""
    token, chat_id = telegram_podesen()
    if not token or not chat_id:
        print(f"{dry_prefix} {poruka}")
        return True
    try:
        posalji_telegram(token, chat_id, poruka)
    except (
        urllib.error.URLError,
        urllib.error.HTTPError,
        TimeoutError,
        OSError,
        RuntimeError,
        json.JSONDecodeError,
    ) as err:
        print(f"[ALERT ERROR] Nije poslato: {err}")
        return False
    print(f"[*] Telegram alert poslat.")
    return True


def obradi_alerte(cursor, recidivisti, prag):
    """Posalji (ili DRY-RUN) samo za nove IP ili kad je broj napada porastao."""
    for ip, broj in recidivisti:
        if not treba_alert(cursor, ip, broj):
            continue
        poruka = f"Mini-SIEM alert: IP {ip} ima {broj} napada (prag {prag})."
        if posalji_alert_poruku(poruka, "[DRY-RUN ALERT]"):
            zapisi_alert(cursor, ip, broj)


def detect_bursts(cursor):
    """Klizeci prozor po IP: BURST_THRESHOLD dogadjaja u BURST_WINDOW_MINUTES minuta."""
    prozor_min = burst_window_minutes()
    prag = burst_threshold()
    prozor = timedelta(minutes=prozor_min)
    redovi = cursor.execute(
        """
        SELECT ip, vrijeme
        FROM incidenti
        WHERE ip != 'N/A'
          AND vrijeme IS NOT NULL
          AND vrijeme != ''
          AND nivo IN ('WARNING', 'ERROR', 'CRITICAL')
        ORDER BY ip, vrijeme
        """
    ).fetchall()

    po_ip = defaultdict(list)
    for ip, vrijeme_s in redovi:
        try:
            po_ip[ip].append(datetime.strptime(vrijeme_s, "%Y-%m-%d %H:%M:%S"))
        except ValueError:
            continue

    print(f"\n[+] Burst (isti IP, {prozor_min} min, prag {prag}):")
    novih = 0
    for ip, vremena in po_ip.items():
        vremena.sort()
        lijevo = 0
        for desno, kraj_dt in enumerate(vremena):
            while vremena[desno] - vremena[lijevo] > prozor:
                lijevo += 1
            broj = desno - lijevo + 1
            if broj < prag:
                continue
            kraj = kraj_dt.strftime("%Y-%m-%d %H:%M:%S")
            vec_ima = cursor.execute(
                "SELECT 1 FROM burst_alerti WHERE ip = ? AND prozor_kraj = ?",
                (ip, kraj),
            ).fetchone()
            if vec_ima:
                continue
            poruka = (
                f"Burst: IP {ip} ima {broj} dogadjaja u {prozor_min} min "
                f"(prozor do {kraj})."
            )
            if not posalji_alert_poruku(poruka, "[DRY-RUN BURST ALERT]"):
                continue
            cursor.execute(
                """
                INSERT OR IGNORE INTO burst_alerti
                    (ip, prozor_kraj, broj_dogadjaja, vrijeme_alarma)
                VALUES (?, ?, ?, ?)
                """,
                (
                    ip,
                    kraj,
                    broj,
                    datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                ),
            )
            novih += 1
    if novih == 0:
        print("    [-] Nema novih burst alarma.")
    return novih


def generate_security_report():
    """SQL agregacije: ukupan broj, top IP, recidivisti sa pragom, burst, opciono alerti."""
    prag = alert_threshold()
    conn = sqlite3.connect(DB_FILE)
    try:
        cursor = conn.cursor()

        print("=" * 65)
        print("       MINI-SIEM & SECURITY INCIDENT MANAGEMENT REPORT       ")
        print("=" * 65)

        cursor.execute("SELECT COUNT(*) FROM incidenti")
        ukupno = cursor.fetchone()[0]
        print(f"[*] Ukupan broj jedinstvenih incidenata u bazi: {ukupno}")

        print("\n[+] Top Attackers (analiza izvora):")
        print(f"{'IP ADRESA':<20} | {'BROJ NAPADA':<12}")
        print("-" * 35)

        cursor.execute(
            """
            SELECT ip, COUNT(*) AS broj_napada
            FROM incidenti
            WHERE ip != 'N/A'
            GROUP BY ip
            ORDER BY broj_napada DESC
            """
        )
        top = cursor.fetchall()
        if top:
            for ip, broj in top:
                print(f"{ip:<20} | {broj:<12}")
        else:
            print("    [-] Nema IP adresa u bazi.")

        print(f"\n[+] Automatska detekcija recidivista (prag >= {prag}):")
        cursor.execute(
            """
            SELECT ip, COUNT(*) AS broj_napada
            FROM incidenti
            WHERE ip != 'N/A'
            GROUP BY ip
            HAVING COUNT(*) >= ?
            ORDER BY broj_napada DESC
            """,
            (prag,),
        )
        recidivisti = cursor.fetchall()
        if recidivisti:
            for ip, broj in recidivisti:
                print(f"    [ALERT] IP: {ip} je registrovan {broj} puta.")
        else:
            print("    [-] Nema IP adresa koje prelaze prag.")

        print("=" * 65)
        obradi_alerte(cursor, recidivisti, prag)
        burst_novih = detect_bursts(cursor)
        conn.commit()
        return burst_novih
    finally:
        conn.close()


def _ip_status(broj, ima_burst, prag, burst_prag):
    if ima_burst or broj >= burst_prag:
        return "Critical"
    if broj >= prag:
        return "Suspicious"
    return "Monitored"


def generate_client_report():
    """Samostalni HTML izvjestaj za klijenta/menadzment. Bez CDN-a."""
    prag = alert_threshold()
    burst_prag = burst_threshold()
    prozor_min = burst_window_minutes()
    putanja = REPORT_FILE
    conn = sqlite3.connect(DB_FILE)
    try:
        cursor = conn.cursor()
        ukupno = cursor.execute("SELECT COUNT(*) FROM incidenti").fetchone()[0]
        recidivisti = cursor.execute(
            """
            SELECT ip, COUNT(*) AS broj_napada
            FROM incidenti
            WHERE ip != 'N/A'
            GROUP BY ip
            HAVING COUNT(*) >= ?
            ORDER BY broj_napada DESC
            """,
            (prag,),
        ).fetchall()
        top = cursor.execute(
            """
            SELECT ip, COUNT(*) AS broj_napada
            FROM incidenti
            WHERE ip != 'N/A'
            GROUP BY ip
            ORDER BY broj_napada DESC
            """
        ).fetchall()
        burstovi = cursor.execute(
            """
            SELECT ip, prozor_kraj, broj_dogadjaja
            FROM burst_alerti
            ORDER BY prozor_kraj DESC, broj_dogadjaja DESC
            """
        ).fetchall()
        burst_ip = {red[0] for red in burstovi}
    finally:
        conn.close()

    najaktivniji = top[0][0] if top else "n/a"
    najaktivniji_broj = top[0][1] if top else 0
    generated = datetime.now().strftime("%Y-%m-%d %H:%M")

    def esc(vrijednost):
        return html.escape(str(vrijednost), quote=True)

    top_rows = []
    for ip, broj in top:
        status = _ip_status(broj, ip in burst_ip, prag, burst_prag)
        klasa = status.lower()
        top_rows.append(
            "<tr>"
            f"<td><code>{esc(ip)}</code></td>"
            f"<td>{broj}</td>"
            f"<td><span class='badge {klasa}'>{esc(status)}</span></td>"
            "</tr>"
        )
    if not top_rows:
        top_rows.append("<tr><td colspan='3'>No source IPs in this dataset.</td></tr>")

    burst_rows = []
    for ip, kraj, broj in burstovi:
        burst_rows.append(
            "<tr>"
            f"<td><code>{esc(ip)}</code></td>"
            f"<td>{esc(kraj)}</td>"
            f"<td>{broj}</td>"
            "</tr>"
        )
    if not burst_rows:
        burst_rows.append(
            "<tr><td colspan='3'>No time-window bursts recorded (needs readable timestamps).</td></tr>"
        )

    if burstovi:
        napomena = (
            f"This run found {ukupno} unique log incidents. "
            f"{len(recidivisti)} address(es) crossed the repeat threshold ({prag}). "
            f"{len(burstovi)} short burst window(s) were recorded "
            f"(same IP, {burst_prag}+ events in {prozor_min} minutes). "
            f"Most active source: {najaktivniji} ({najaktivniji_broj} events). "
            "Recommended next step: review SSH, VPN and firewall rules for the "
            "addresses marked Critical, confirm the activity is expected, and "
            "keep this report with your change/incident notes. "
            "This file is evidence of log review on this host — not a full SIEM "
            "and not a legal opinion."
        )
    elif recidivisti:
        napomena = (
            f"This run found {ukupno} unique log incidents. "
            f"{len(recidivisti)} address(es) repeated at or above threshold {prag}. "
            "No time-window burst was stored (many lab lines have no timestamp). "
            "Recommended next step: check login and firewall policy for the "
            "Suspicious / Critical IPs listed above. "
            "This is a local log summary for a small server, not an enterprise SIEM."
        )
    else:
        napomena = (
            f"This run found {ukupno} unique log incidents and no repeat-IP "
            "threshold crossings. Continue periodic review. "
            "This is a local log summary, not an enterprise SIEM."
        )

    dokument = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Security Log &amp; Incident Summary</title>
  <style>
    :root {{
      --bg: #f4f6f8;
      --card: #ffffff;
      --ink: #1b2430;
      --muted: #5c6b7a;
      --line: #e2e8ef;
      --accent: #1f4e79;
      --critical: #9b2335;
      --suspicious: #9a6b12;
      --monitored: #2c6e49;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: "Segoe UI", Calibri, Arial, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.45;
    }}
    header {{
      background: var(--accent);
      color: #fff;
      padding: 28px 32px 24px;
    }}
    header p {{ margin: 8px 0 0; opacity: 0.85; font-size: 14px; }}
    h1 {{ margin: 0; font-size: 26px; font-weight: 600; letter-spacing: 0.01em; }}
    main {{ max-width: 980px; margin: 0 auto; padding: 24px 20px 48px; }}
    .kpis {{
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 12px;
      margin: -36px 0 28px;
    }}
    .kpi {{
      background: var(--card);
      border: 1px solid var(--line);
      border-radius: 10px;
      padding: 16px 18px;
    }}
    .kpi span {{ display: block; font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi strong {{ display: block; margin-top: 8px; font-size: 26px; font-weight: 650; }}
    section {{
      background: var(--card);
      border: 1px solid var(--line);
      border-radius: 10px;
      padding: 20px 22px;
      margin-bottom: 16px;
    }}
    h2 {{ margin: 0 0 14px; font-size: 16px; color: var(--accent); }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--line); }}
    th {{ color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }}
    code {{ font-family: Consolas, "Courier New", monospace; font-size: 13px; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }}
    .badge.critical {{ background: #fde8eb; color: var(--critical); }}
    .badge.suspicious {{ background: #fff3d6; color: var(--suspicious); }}
    .badge.monitored {{ background: #e5f6ec; color: var(--monitored); }}
    .note {{ color: var(--muted); font-size: 14px; }}
    footer {{ color: var(--muted); font-size: 12px; padding-top: 8px; }}
    @media (max-width: 800px) {{
      .kpis {{ grid-template-columns: 1fr 1fr; margin-top: 16px; }}
    }}
    @media print {{
      body {{ background: #fff; }}
      header {{ print-color-adjust: exact; -webkit-print-color-adjust: exact; }}
      .kpis {{ margin-top: 16px; }}
    }}
  </style>
</head>
<body>
  <header>
    <h1>Security Log &amp; Incident Summary</h1>
    <p>Generated {esc(generated)} &nbsp;|&nbsp; Local log review (not a production SIEM)</p>
  </header>
  <main>
    <div class="kpis">
      <article class="kpi"><span>Unique incidents</span><strong>{ukupno}</strong></article>
      <article class="kpi"><span>Active repeat sources</span><strong>{len(recidivisti)}</strong></article>
      <article class="kpi"><span>Burst windows</span><strong>{len(burstovi)}</strong></article>
      <article class="kpi"><span>Top source</span><strong style="font-size:18px">{esc(najaktivniji)}</strong></article>
    </div>
    <section>
      <h2>Top sources</h2>
      <table>
        <thead><tr><th>IP address</th><th>Incidents</th><th>Status</th></tr></thead>
        <tbody>
          {''.join(top_rows)}
        </tbody>
      </table>
    </section>
    <section>
      <h2>Detected burst windows</h2>
      <table>
        <thead><tr><th>IP address</th><th>Window end</th><th>Events in window</th></tr></thead>
        <tbody>
          {''.join(burst_rows)}
        </tbody>
      </table>
    </section>
    <section>
      <h2>Management note</h2>
      <p class="note">{esc(napomena)}</p>
    </section>
    <footer>Confidential operations record. Review SSH, VPN and firewall policy for Critical addresses. Not legal advice.</footer>
  </main>
</body>
</html>
"""
    with open(putanja, "w", encoding="utf-8") as handle:
        handle.write(dokument)
    return putanja


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Lokalni log/alert agent: cita .log/.bak pored skripte, upisuje "
            "incidente u SQLite i salje opcione alerte. Nije puni SIEM."
        )
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help=(
            "Nakon ingestije i detekcije upisi security_report.html pored skripte "
            "(poslovni HTML izvjestaj). Bez ovog flaga izvjestaj se ne pravi."
        ),
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    load_env_file()
    print("[*] Pokrecem lokalni Security Agent...")
    novi, duplikati = parse_and_ingest_logs()
    print(f"[*] Ingestija zavrsena. Novi unosi: {novi} | Preskoceni duplikati: {duplikati}\n")
    generate_security_report()
    if args.report:
        izvjestaj = generate_client_report()
        print(f"[*] Poslovni HTML izvjestaj: {izvjestaj}")

