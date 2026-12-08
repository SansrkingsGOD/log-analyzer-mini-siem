
import argparse
import html
import os
import re
from collections import Counter
from datetime import datetime


# --------------------------------------------------
# 1. SSH AUTHENTICATION LOG PATTERNS
# --------------------------------------------------

FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)

ACCEPTED_RE = re.compile(
    r"Accepted password for (?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)


# --------------------------------------------------
# 2. LOG PARSING
# --------------------------------------------------

def parse_time(line, year=None):
    """Parse the timestamp from a traditional SSH auth log."""
    if year is None:
        year = datetime.now().year

    raw = " ".join(line[:15].split())

    return datetime.strptime(
        f"{year} {raw}",
        "%Y %b %d %H:%M:%S"
    )


def parse_log(path, year=None):
    """Read SSH authentication events from a log file."""
    events = []
    skipped = 0

    with open(path, "r", encoding="utf-8", errors="replace") as file:
        for line in file:
            match = FAILED_RE.search(line)
            status = "failed"

            if not match:
                match = ACCEPTED_RE.search(line)
                status = "accepted"

            if not match:
                continue

            try:
                timestamp = parse_time(line, year)
            except ValueError:
                skipped += 1
                continue

            events.append({
                "time": timestamp,
                "status": status,
                "user": match.group("user"),
                "ip": match.group("ip"),
            })

    return events, skipped


# --------------------------------------------------
# 3. BASIC STATISTICS
# --------------------------------------------------

def basic_stats(events, skipped):
    failed = [
        event for event in events
        if event["status"] == "failed"
    ]

    accepted = [
        event for event in events
        if event["status"] == "accepted"
    ]

    print("\n========== MINI SIEM: LOG ANALYSIS ==========")

    print(f"Total authentication events: {len(events)}")
    print(f"Failed logins: {len(failed)}")
    print(f"Successful logins: {len(accepted)}")
    print(f"Skipped malformed timestamps: {skipped}")

    print("\nTop 5 IPs by failed login attempts:")

    for ip, count in Counter(
        event["ip"] for event in failed
    ).most_common(5):
        print(f"  {ip}: {count}")

    print("\nTop 5 targeted usernames:")

    for user, count in Counter(
        event["user"] for event in failed
    ).most_common(5):
        print(f"  {user}: {count}")

    print("\n============================================")


# --------------------------------------------------
# 4. BRUTE-FORCE DETECTION
# --------------------------------------------------

def detect_brute_force(events, threshold=10, window_seconds=60):
    failed_times = {}

    for event in events:
        if event["status"] == "failed":
            failed_times.setdefault(
                event["ip"], []
            ).append(event["time"])

    findings = []

    for ip, times in failed_times.items():
        times.sort()

        start = 0
        best = 0

        for end in range(len(times)):
            while (
                times[end] - times[start]
            ).total_seconds() > window_seconds:
                start += 1

            best = max(best, end - start + 1)

        if best >= threshold:
            findings.append({
                "ip": ip,
                "burst": best,
                "total": len(times),
            })

    print("\n========== BRUTE-FORCE DETECTION ==========")

    if not findings:
        print("No brute-force attempts detected.")

    for finding in findings:
        print(
            f"[HIGH] {finding['ip']}: "
            f"{finding['burst']} failed logins within "
            f"{window_seconds} seconds "
            f"(Total: {finding['total']})"
        )

    return findings


# --------------------------------------------------
# 5. POSSIBLE COMPROMISE DETECTION
# --------------------------------------------------

def detect_compromise(events, threshold=10):
    failed_count = {}
    findings = []

    for event in sorted(events, key=lambda item: item["time"]):
        ip = event["ip"]

        if event["status"] == "failed":
            failed_count[ip] = failed_count.get(ip, 0) + 1

        elif event["status"] == "accepted":
            prior = failed_count.get(ip, 0)

            if prior >= threshold:
                finding = {
                    "ip": ip,
                    "user": event["user"],
                    "prior_failures": prior,
                    "time": event["time"],
                }

                findings.append(finding)

    print("\n========== POSSIBLE COMPROMISE ==========")

    if not findings:
        print("No suspicious successful logins detected.")

    for finding in findings:
        print(
            f"[CRITICAL] {finding['ip']} logged in as "
            f"'{finding['user']}' after "
            f"{finding['prior_failures']} failed attempts "
            f"at {finding['time']}"
        )

    return findings


# --------------------------------------------------
# 6. HTML REPORT GENERATION
# --------------------------------------------------

def save_html_report(path, events, brute, compromise):
    os.makedirs("reports", exist_ok=True)

    failed = [
        event for event in events
        if event["status"] == "failed"
    ]

    accepted = [
        event for event in events
        if event["status"] == "accepted"
    ]

    top_ips = Counter(
        event["ip"] for event in failed
    ).most_common(5)

    top_users = Counter(
        event["user"] for event in failed
    ).most_common(5)

    def safe(value):
        return html.escape(str(value))

    def table_rows(items, columns):
        if not items:
            return (
                f"<tr><td colspan='{columns}'>"
                "No findings detected</td></tr>"
            )

        output = []

        for item in items:
            cells = "".join(
                f"<td>{safe(value)}</td>"
                for value in item
            )
            output.append(f"<tr>{cells}</tr>")

        return "".join(output)

    compromise_rows = table_rows(
        [
            (
                item["ip"],
                item["user"],
                item["prior_failures"],
                item["time"],
                "CRITICAL",
            )
            for item in compromise
        ],
        5,
    )

    brute_rows = table_rows(
        [
            (
                item["ip"],
                item["burst"],
                item["total"],
                "HIGH",
            )
            for item in brute
        ],
        4,
    )

    ip_rows = table_rows(top_ips, 2)
    user_rows = table_rows(top_users, 2)

    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Mini SIEM | Security Report</title>

<style>
* {{
    box-sizing: border-box;
}}

body {{
    background: #0d1117;
    color: #e6edf3;
    font-family: Segoe UI, Arial, sans-serif;
    margin: 0;
    padding: 40px;
}}

.container {{
    max-width: 1150px;
    margin: auto;
}}

h1 {{
    color: #58a6ff;
    margin-bottom: 8px;
}}

.subtitle {{
    color: #8b949e;
    margin-bottom: 30px;
}}

.cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 16px;
    margin: 30px 0;
}}

.card {{
    background: #161b22;
    padding: 22px;
    border-radius: 10px;
    border: 1px solid #30363d;
}}

.card b {{
    display: block;
    font-size: 30px;
    color: #58a6ff;
    margin-bottom: 8px;
}}

.card.danger b {{
    color: #ff625e;
}}

.card span {{
    color: #8b949e;
}}

h2 {{
    color: #c9d1d9;
    margin-top: 38px;
    border-bottom: 1px solid #30363d;
    padding-bottom: 12px;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    background: #161b22;
    margin-top: 16px;
    border-radius: 8px;
    overflow: hidden;
}}

th, td {{
    padding: 13px;
    text-align: left;
    border: 1px solid #30363d;
}}

th {{
    background: #21262d;
    color: #58a6ff;
}}

td {{
    color: #e6edf3;
}}

tr:hover {{
    background: #1c2128;
}}

.footer {{
    color: #8b949e;
    margin-top: 40px;
    font-size: 13px;
}}

@media(max-width: 650px) {{
    body {{
        padding: 18px;
    }}

    table {{
        font-size: 12px;
    }}

    th, td {{
        padding: 8px;
    }}
}}
</style>
</head>

<body>
<div class="container">

<h1>Mini SIEM Security Report</h1>

<p class="subtitle">
SSH Authentication Log Analysis<br>
Source: {safe(path)}<br>
Generated: {safe(generated)}
</p>

<div class="cards">

<div class="card">
<b>{len(events)}</b>
<span>Total Authentication Events</span>
</div>

<div class="card">
<b>{len(failed)}</b>
<span>Failed Logins</span>
</div>

<div class="card">
<b>{len(accepted)}</b>
<span>Successful Logins</span>
</div>

<div class="card danger">
<b>{len(compromise)}</b>
<span>Possible Compromise Events</span>
</div>

</div>

<h2>Possible Compromise</h2>

<table>
<tr>
<th>Attacker IP</th>
<th>Username</th>
<th>Prior Failures</th>
<th>Event Time</th>
<th>Severity</th>
</tr>
{compromise_rows}
</table>

<h2>Brute-Force Sources</h2>

<table>
<tr>
<th>Attacker IP</th>
<th>Failed Logins / 60s</th>
<th>Total Failed</th>
<th>Severity</th>
</tr>
{brute_rows}
</table>

<h2>Top Attacking IPs</h2>

<table>
<tr>
<th>IP Address</th>
<th>Failed Logins</th>
</tr>
{ip_rows}
</table>

<h2>Most Targeted Usernames</h2>

<table>
<tr>
<th>Username</th>
<th>Failed Logins</th>
</tr>
{user_rows}
</table>

<div class="footer">
Mini SIEM - Educational Cybersecurity Project
</div>

</div>
</body>
</html>
"""

    filename = os.path.splitext(
        os.path.basename(path)
    )[0]

    output_path = os.path.join(
        "reports",
        f"{filename}_report.html"
    )

    with open(output_path, "w", encoding="utf-8") as file:
        file.write(page)

    print(f"\nHTML report saved: {output_path}")


# --------------------------------------------------
# 7. COMMAND-LINE INTERFACE
# --------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description=(
            "Mini SIEM - SSH Authentication Log Analyzer"
        )
    )

    parser.add_argument(
        "--input",
        "-i",
        required=True,
        help="Path to SSH authentication log",
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=10,
        help="Failed login threshold (default: 10)",
    )

    parser.add_argument(
        "--window",
        type=int,
        default=60,
        help="Brute-force detection window in seconds (default: 60)",
    )

    parser.add_argument(
        "--year",
        type=int,
        default=datetime.now().year,
        help="Year used for syslog timestamps (default: current year)",
    )

    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Skip HTML report generation",
    )

    args = parser.parse_args()

    if args.threshold < 1 or args.window < 1:
        parser.error("--threshold and --window must be positive integers")

    if not os.path.isfile(args.input):
        parser.error(f"Input file does not exist: {args.input}")

    try:
        events, skipped = parse_log(args.input, args.year)

        if not events:
            print("No valid SSH authentication events found.")
            return

        basic_stats(events, skipped)

        brute = detect_brute_force(
            events,
            args.threshold,
            args.window,
        )

        compromise = detect_compromise(
            events,
            args.threshold,
        )

        if not args.no_report:
            save_html_report(
                args.input,
                events,
                brute,
                compromise,
            )

        print("\n========== ANALYSIS SUMMARY ==========")
        print(f"Brute-force IPs detected: {len(brute)}")
        print(f"Possible compromise events: {len(compromise)}")
        print("\nAnalysis completed successfully.")

    except PermissionError:
        parser.error("Permission denied while reading the input file.")

    except OSError as error:
        parser.error(f"File operation failed: {error}")


if __name__ == "__main__":
    main()
