# Operation Log Recon

[Explore the interactive report](https://samuelhatangimana.github.io/operation-log-recon/) · [My portfolio](https://samuelhatangimana.github.io/)

I started this project during my Python Fundamentals training. My first script printed the same authentication log several times under different headings. I wanted to answer a simpler question. If I’m looking for failed login attempts, which lines should I actually read?

This version checks the service and message together. It keeps the original line number and timestamp so I can go back to the record that produced a result.

## Run it locally

Python 3.9 or later. No external packages required.

```sh
python src/log_recon.py sample_logs/auth_sample.log
python src/log_recon.py sample_logs/auth_sample.log --format json
python src/log_recon.py sample_logs/auth_sample.log --format csv --output findings.csv
python -m unittest discover -s tests -v
```

Use a new output filename. The tool refuses to overwrite existing files. Only analyze logs you are authorized to read. JSON and CSV include original messages, which may contain private data. Keep real logs and reports out of Git. Treat exported data as untrusted text.

## What I found in the fictional sample

| Event | Lines | Count |
|---|---|---:|
| Failed SSH password | 1, 8 | 2 |
| sudo command record | 2 | 1 |
| sudo authentication failure | 3, 9 | 2 |
| Account created | 4 | 1 |
| Account deleted | 5 | 1 |
| Password changed | 6 | 1 |

Line 7 records a successful SSH login. I left it in to check that the failed-login rule ignored it. Line 9 includes a command and two incorrect password attempts. I counted it once as a failure. The command field alone does not prove the command ran.

I count matching lines, not unique incidents or individual attempts. These patterns cover selected Linux log formats and can miss other messages. Traditional syslog timestamps are kept without adding a year or timezone. The browser report uses precomputed sample results. It does not read your device or monitor live activity.

[Python source](src/log_recon.py) · [Tests](tests/test_log_recon.py) · [Fictional sample](sample_logs/auth_sample.log)
