import json
import os
import re
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# Fajlovi pored ove skripte, ne zavise od toga iz kog foldera je pokrenes.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "security.db")
ENV_FILE = os.path.join(BASE_DIR, ".env")
IP_REGEX = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
NIVOI = ("CRITICAL", "ERROR", "WARNING")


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


def alert_threshold():
    raw = os.getenv("ALERT_THRESHOLD", "2").strip()
    try:
        prag = int(raw)
    except ValueError:
        return 2
    return prag if prag >= 1 else 2


def telegram_podesen():
    token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
    chat_id = (os.getenv("TELEGRAM_CHAT_ID") or "").strip()
    return token, chat_id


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
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS alerti (
                ip TEXT PRIMARY KEY,
                zadnji_broj_napada INTEGER,
                vrijeme TEXT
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

                    cursor.execute(
                        """
                        INSERT OR IGNORE INTO incidenti (fajl, linija, nivo, ip, opis)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (ime, broj_linije, nivo, ip_adresa, cista),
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


def obradi_alerte(cursor, recidivisti, prag):
    """Posalji (ili DRY-RUN) samo za nove IP ili kad je broj napada porastao."""
    token, chat_id = telegram_podesen()
    for ip, broj in recidivisti:
        if not treba_alert(cursor, ip, broj):
            continue
        poruka = f"Mini-SIEM alert: IP {ip} ima {broj} napada (prag {prag})."
        if not token or not chat_id:
            print(f"[DRY-RUN ALERT] {poruka}")
            zapisi_alert(cursor, ip, broj)
            continue
        try:
            posalji_telegram(token, chat_id, poruka)
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, RuntimeError, json.JSONDecodeError) as err:
            print(f"[ALERT ERROR] Nije poslato za {ip}: {err}")
            continue
        print(f"[*] Telegram alert poslat za {ip} ({broj}).")
        zapisi_alert(cursor, ip, broj)


def generate_security_report():
    """SQL agregacije: ukupan broj, top IP, recidivisti sa pragom, opciono alerti."""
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
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    load_env_file()
    print("[*] Pokrecem lokalni Security Agent...")
    novi, duplikati = parse_and_ingest_logs()
    print(f"[*] Ingestija zavrsena. Novi unosi: {novi} | Preskoceni duplikati: {duplikati}\n")
    generate_security_report()
