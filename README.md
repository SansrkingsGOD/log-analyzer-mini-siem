
# Log Analyzer – Mini SIEM

A lightweight Python-based security tool that analyzes SSH authentication logs to identify brute-force attacks and possible account compromise.

Built using **Python standard libraries**, with no external dependencies. Generates a dark-themed HTML security report.

## Features

- SSH authentication log parsing
- Failed and successful login statistics
- Brute-force detection using a sliding time window
- Possible account compromise detection
- Top attacking IP addresses
- Most targeted usernames
- Configurable detection thresholds
- HTML security report generation
- Command-line interface (CLI)

## Detection Capabilities

| Detection | Logic |
|---|---|
| Brute Force | Detects repeated failed logins from an IP within a configurable time window |
| Possible Compromise | Flags a successful login from an IP after repeated failed attempts |

## Project Structure

```text
log-analyzer-mini-siem/
├── analyzer.py
├── generate_logs.py
├── samples/
│   └── auth.log
├── reports/
│   └── auth_report.html
├── README.md
├── LICENSE
└── .gitignore
```

## Requirements

- Python 3.8 or later
- Windows, Linux, or macOS
- No external Python packages required

## Installation

```bash
git clone https://github.com/SansrkingsGOD/log-analyzer-mini-siem.git
cd log-analyzer-mini-siem
```

## Generate Sample Logs

```bash
python generate_logs.py
```

## Usage

Run the analyzer:

```bash
python analyzer.py --input samples/auth.log
```

Run with custom detection settings:

```bash
python analyzer.py --input samples/auth.log --threshold 15 --window 120
```

Skip HTML report generation:

```bash
python analyzer.py --input samples/auth.log --no-report
```

View available options:

```bash
python analyzer.py --help
```

## CLI Options

| Argument | Description | Default |
|---|---|---|
| `--input`, `-i` | Path to SSH authentication log | Required |
| `--threshold` | Failed login threshold | 10 |
| `--window` | Brute-force detection window in seconds | 60 |
| `--year` | Year used for syslog timestamps | Current year |
| `--no-report` | Skip HTML report generation | Disabled |

## Sample Analysis

The sample dataset demonstrates:

- 112 authentication events
- 99 failed login attempts
- 13 successful logins
- 3 detected brute-force IPs
- 1 possible compromise event

### Terminal Output

![Terminal Output](screenshot.png)

### HTML Security Report

![HTML Security Report](report.png)


The analyzer generates a report at:

```text
reports/auth_report.html
```

The report includes authentication statistics, possible compromise events, brute-force sources, attacking IPs, and targeted usernames.

## Limitations

- Designed for OpenSSH password-authentication log formats.
- Syslog timestamps may not contain a year; the analyzer uses a configurable year.
- Detection is rule-based and may produce false positives.
- This is an educational project, not a production SIEM solution.

## Future Improvements

- IP geolocation and threat intelligence integration
- JSON and CSV report exports
- Apache and Nginx log analysis
- Additional authentication attack detection
- Interactive security dashboard

## Disclaimer

This tool is intended for educational purposes and authorized defensive security analysis only.

## License

This project is licensed under the MIT License.
