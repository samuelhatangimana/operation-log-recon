import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from log_recon import analyze

class AnalyzerTests(unittest.TestCase):
    def test_categories(self):
        sample = Path(__file__).resolve().parents[1] / 'sample_logs' / 'auth_sample.log'
        with sample.open() as stream:
            events = analyze(stream)
        self.assertEqual({e['event'] for e in events}, {'ssh_failed_login', 'sudo_command', 'sudo_auth_failure', 'user_created', 'user_deleted', 'password_changed'})
        self.assertEqual(len(events), 8)

    def test_no_match(self):
        self.assertEqual(analyze(['normal unrelated entry']), [])

    def test_iso(self):
        row = '2026-10-15T09:00:00+02:00 lab sshd[123]: Failed password for demo'
        self.assertEqual(analyze([row])[0]['timestamp'], row.split()[0])

    def test_syslog(self):
        row = 'Oct  5 09:10:02 lab userdel[1]: delete user demo'
        self.assertEqual(analyze([row])[0]['timestamp'], 'Oct  5 09:10:02')

    def test_unrelated_service(self):
        self.assertFalse(analyze(['lab other: Failed password for demo']))

    def test_failure_precedence(self):
        row = 'sudo[42]: 2 incorrect password attempts ; COMMAND=/usr/bin/id'
        self.assertEqual(analyze([row])[0]['event'], 'sudo_auth_failure')

    def test_no_overwrite(self):
        import subprocess
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as folder:
            p = Path(folder)/'sample.log'
            p.write_text('keep me')
            script = Path(__file__).resolve().parents[1]/'src/log_recon.py'
            result = subprocess.run([sys.executable, script, p, '--output', p], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(p.read_text(), 'keep me')
