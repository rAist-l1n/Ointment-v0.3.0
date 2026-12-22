# Ointment • v0.3.0

A local HTTP forward proxy for learning how requests travel between a client and a web server. Python 3.10+ with no third-party dependencies.

## Offline lab

Extract the ZIP and open PowerShell in the folder containing ointment.py.

```powershell
py ointment.py --demo
```

Open http://127.0.0.1:8765/ in your browser. The local dashboard polls once per second. Filter by decision or destination. Use --dashboard-port 8766 if needed. Traffic history persists in SQLite. Counts cover handled GET, HEAD and CONNECT requests. Unsupported methods and malformed requests rejected by Python before dispatch are omitted. Any local user can view this dashboard while running.

In another PowerShell window run these commands.

```powershell
curl.exe -i --noproxy "unused.invalid" -x http://127.0.0.1:8080 http://demo.test/
curl.exe -i --noproxy "unused.invalid" -x http://127.0.0.1:8080 http://blocked.test/
```

Expect 200 with a message from the local web server, then 403 from Ointment. Demo mode routes demo.test to a temporary loopback server and denies every other destination. Add demo.test to blocked.txt and repeat the first command to see it switch to 403. Remove that line to restore access. Rules reload on each request.

Press Ctrl+C to stop. Use --port 8888 if 8080 is busy and change the curl commands to match. Substitute python for py if needed.

## Normal mode

Run `py ointment.py` without --demo. Use curl with the same proxy flag and a public HTTP URL. Only explicitly configured clients use Ointment. It leaves system proxy settings alone.

The proxy checks the requested hostname against blocked.txt, resolves an IPv4 address, checks it and connects directly to that address. Rules match a hostname and its subdomains. Aliases and direct IP addresses can bypass name rules. This is a learning tool for a trusted machine, unsuitable for enforcing network policy.

Only HTTP GET and HEAD on port 80 are supported. HTTPS tunnels, uploads, cookies and authentication are unsupported. HTTP traffic is plaintext. Use public test pages without sensitive data. The proxy rebuilds request headers and returns only selected response headers. Redirects may lead to unsupported HTTPS pages.

Console logs show time, decision, status, method and destination for handled requests. No log file is created.

## Tests

Run `py -m unittest -v` in the extracted folder. Tests use temporary local ports. Keep demo.test unblocked for the forwarding tests.

## Dashboard guide

- Overview shows all-time totals, the last 30 minutes of traffic, five top destinations and six recent matches.
- Traffic shows 50 matches per page. Search by destination or decision. Click a row or press Enter on it to see timing and reason. ALLOW means forwarded, even if the upstream server returned an error. Timing ends at response headers or the local decision.
- Export all CSV downloads all recorded events in UTC regardless of filters. The dashboard uses local time.
- Blocklist edits blocked.txt. In demo mode add demo.test, retry the request, then remove the entry and retry. Other domains stay denied in demo mode.
- Settings stores a refresh interval in the browser. The dashboard uses the exact address printed at startup.

Keep the project in a writable folder. If upgrading, copy your customized blocked.txt before launch. Previous in-memory sessions cannot be imported. Demo and normal traffic share traffic.sqlite. The database grows until you stop Ointment and delete the database and any matching -wal and -shm files. Keep databases and exports private. The dashboard has no user authentication. Use only on your own trusted machine. Local programs can change rules. Do not expose either port on a network.
