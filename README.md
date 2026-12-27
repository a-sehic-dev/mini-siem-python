# Mini-SIEM (local security agent)

Local defensive log agent in Python. Reads `.log` / `.bak` files next to the script or in `samples/`, stores unique incidents in SQLite, ranks source IPs, detects short burst windows, and can write a client-facing HTML report.

No firewall changes. Lab / own files only — not a production SIEM.

Related tools: [linux-log-agent](https://github.com/a-sehic-dev/linux-log-agent), [file-integrity-monitor](https://github.com/a-sehic-dev/file-integrity-monitor).

## What it does

- Finds `WARNING`, `ERROR` and `CRITICAL` lines
- Extracts IPv4 addresses
- Inserts with `UNIQUE` + `INSERT OR IGNORE` (no duplicate descriptions)
- Ranks IPs with `GROUP BY` / `HAVING COUNT(*) >= threshold`
- Alerts only when an IP is new or its count **increased** (`alerti` table)
- Burst: same IP reaches `BURST_THRESHOLD` events inside `BURST_WINDOW_MINUTES` (defaults 5 / 5)
- `--report` writes `security_report.html` (KPI cards, top sources, burst windows, short management note)

## Run

Python 3, standard library only.

```bash
python mini_siem.py
python mini_siem.py --help
python mini_siem.py --report
```

Second run should insert 0 new rows if the samples did not change. Without Telegram credentials it prints `[DRY-RUN ALERT]` once per IP/count, then stays quiet.

`security_report.html` is gitignored — local evidence, not committed.

## Isolated demo (screenshots)

Does not touch `security.db` next to this README:

```bash
python generate_demo_logs.py
python demo_run/mini_siem.py --report
```

Open `demo_run/security_report.html`. The demo log uses RFC 5737 documentation IPs only (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`). Folder `demo_run/` is gitignored.

## Optional Telegram

Copy `.env.example` to `.env` (gitignored):

```
TELEGRAM_BOT_TOKEN=your_token
TELEGRAM_CHAT_ID=your_chat_id
ALERT_THRESHOLD=2
BURST_WINDOW_MINUTES=5
BURST_THRESHOLD=5
```

If send fails, the report still prints. Tokens never belong in the repo.

Burst correlation needs a readable timestamp on the line (`2026-12-27 16:10:05` or syslog `Nov 11 20:01:11`). Lines without a time still go into `incidenti`, but are not counted in a burst.

## License

MIT
