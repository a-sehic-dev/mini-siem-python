# Mini-SIEM (local security agent)

Local defensive log agent in Python. Reads `.log` / `.bak` files next to the script or in `samples/`, stores unique incidents in SQLite, ranks source IPs, and optionally alerts on repeat offenders.

No firewall changes. Lab / own files only — not a production SIEM.

Related tools: [linux-log-agent](https://github.com/a-sehic-dev/linux-log-agent), [file-integrity-monitor](https://github.com/a-sehic-dev/file-integrity-monitor).

## What it does

- Finds `WARNING`, `ERROR`, `CRITICAL` lines
- Extracts IPv4 addresses
- Inserts with `UNIQUE` + `INSERT OR IGNORE` (no duplicate descriptions)
- Ranks IPs with `GROUP BY` / `HAVING COUNT(*) >= threshold`
- Alerts only when an IP is new or its count **increased** (`alerti` table)

## Run

Python 3, standard library only.

```bash
python mini_siem.py
```

Second run should insert 0 new rows if the samples did not change. Without Telegram credentials it prints `[DRY-RUN ALERT]` once per IP/count, then stays quiet.

## Optional Telegram

Copy `.env.example` to `.env` (gitignored):

```
TELEGRAM_BOT_TOKEN=your_token
TELEGRAM_CHAT_ID=your_chat_id
ALERT_THRESHOLD=2
```

If send fails, the report still prints. Tokens never belong in the repo.

## License

MIT
