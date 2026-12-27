"""Read-only Linux authentication log event summarizer."""
import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

TIMESTAMP = re.compile(
    r'^(?:\d{4}-\d{2}-\d{2}[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?'
    r'|[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)(?=\s|$)'
)
SERVICE = re.compile(r'^(?:\S+\s+)?(sshd(?:-session)?|sudo|useradd|adduser|userdel|passwd)(?:\[\d+\])?:\s*(.*)$', re.I)


def classify(service, body):
    if service.startswith('sshd') and body.lower().startswith('failed password for '):
        return 'ssh_failed_login'
    if service == 'sudo':
        prefix, separator, _ = body.partition('COMMAND=')
        if re.search('authentication failure|incorrect password', prefix, re.I):
            return 'sudo_auth_failure'
        if separator:
            return 'sudo_command'
    if service in ('useradd', 'adduser') and re.search(r'new user:|adding user', body, re.I):
        return 'user_created'
    if service == 'userdel' and re.search('delete user|removed user', body, re.I):
        return 'user_deleted'
    if service == 'passwd' and re.search('password changed|password updated successfully', body, re.I):
        return 'password_changed'


def analyze(lines):
    events = []
    for number, raw in enumerate(lines, 1):
        line = raw.rstrip('\r\n')
        stamp = TIMESTAMP.match(line)
        message = line[stamp.end():].lstrip() if stamp else line
        match = SERVICE.match(message)
        if match:
            event = classify(match[1].lower(), match[2])
            if event:
                events.append(dict(line=number, timestamp=stamp[0] if stamp else '',
                                   event=event, message=line))
    return events


def main():
    parser = argparse.ArgumentParser(description='Summarize Linux authentication events from an existing log file.')
    parser.add_argument('logfile', type=Path, help='Path to a Linux authentication log')
    parser.add_argument('--format', choices=['text', 'json', 'csv'], default='text')
    parser.add_argument('--output', type=Path, help='Write results to a file instead of stdout')
    args = parser.parse_args()
    try:
        with args.logfile.open(encoding='utf-8', errors='replace') as stream:
            events = analyze(stream)
    except OSError as exc:
        parser.exit(1, f'Cannot read log: {exc}\n')
    if args.format == 'json':
        result = json.dumps({'counts': dict(Counter(e['event'] for e in events)), 'events': events}, indent=2)
    elif args.format == 'csv':
        import io
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=['line', 'timestamp', 'event', 'message'])
        writer.writeheader()
        writer.writerows(events)
        result = buffer.getvalue()
    else:
        counts = Counter(e['event'] for e in events)
        result = 'Operation Log Recon — event summary\n' + ('\n'.join(f'{name}: {count}' for name, count in sorted(counts.items())) if counts else 'No matching events')
    if args.output:
        try:
            with args.output.open('x', encoding='utf-8', newline='') as output:
                output.write(result.rstrip('\r\n') + '\n')
        except OSError as exc:
            parser.exit(1, f'Cannot write output: {exc}\n')
    else:
        print(result)

if __name__ == '__main__':
    main()
