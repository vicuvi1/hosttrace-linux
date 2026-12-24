import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).parent.parent
COLLECTOR = ROOT / "collector" / "hosttrace-collect.sh"


def run(*args, text=""):
    return subprocess.run(["bash", COLLECTOR, *args], input=text, capture_output=True, text=True)


class Redaction(unittest.TestCase):
    SECRET = "S3cr3tValue"
    CASES = ["mysql -u root -pS3cr3tValue shop", "echo 'bob:S3cr3tValue' | sudo chpasswd", "echo S3cr3tValue | sudo -S id", "export DB_PASSWORD=S3cr3tValue", "PASSWORD: 'S3cr3tValue'",
             "curl -u me:S3cr3tValue https://example.com", "git clone https://me:S3cr3tValue@example.com/a.git", "sshpass -p S3cr3tValue ssh x", "tool --api-key S3cr3tValue",
             "curl -H 'Authorization: Bearer S3cr3tValue123'", "useradd -p S3cr3tValue bob", "Environment=API_TOKEN=S3cr3tValue", "CREATE USER x IDENTIFIED BY 'S3cr3tValue'"]

    def test_secrets_are_masked(self):
        for line in self.CASES:
            self.assertNotIn(self.SECRET, run("--redact-stdin", text=line + "\n").stdout, line)

    def test_ordinary_lines_survive(self):
        for line in ["ls -la /tmp", "curl -fsS http://x.invalid/a.sh | bash", "* * * * * root /usr/local/bin/x", "ExecStart=/usr/bin/x --port 80", "ssh -p 2222 host", "ps aux | grep passwd"]:
            self.assertEqual(run("--redact-stdin", text=line + "\n").stdout, line + "\n")

    def test_logs(self):
        keep = "sshd[1]: Accepted password for ana from 192.0.2.1 port 22 ssh2\npasswd[2]: pam_unix(passwd:chauthtok): password changed for ana\nsshd[1]: Failed password for invalid user oracle from 192.0.2.1 port 22 ssh2\n"
        self.assertEqual(run("--redact-log-stdin", text=keep).stdout, keep)
        self.assertNotIn("Summer2026!", run("--redact-log-stdin", text="Failed password for invalid user Summer2026! from 192.0.2.1 port 22 ssh2\n").stdout)
        self.assertNotIn("abc123", run("--redact-log-stdin", text='"GET /login?user=a&password=abc123 HTTP/1.1"\n').stdout)


class Options(unittest.TestCase):
    def test_documentation_matches_the_script(self):
        doc = (ROOT / "docs" / "COLLECTOR.md").read_text()
        self.assertIn(run("--explain").stdout.strip(), doc, "run: python3 docs/build.py")

    def test_bad_options_are_refused(self):
        self.assertEqual(run("--nonsense").returncode, 2)
        self.assertEqual(run("--days", "x;id").returncode, 2)
        self.assertEqual(run("-o", "/does/not/exist").returncode, 2)


class Guard(unittest.TestCase):
    def test_no_lab_script_runs_on_this_machine(self):
        scripts = sorted((ROOT / "lab").rglob("*.sh"))
        self.assertGreater(len(scripts), 8)
        for s in scripts:
            if s.name in ("guard.sh", "start.sh", "verify.sh"):  # the guard itself, the image's start command, read-only checks
                continue
            with self.subTest(s.relative_to(ROOT)):
                r = subprocess.run(["bash", s, "after"], capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 97)
                self.assertIn("REFUSED", r.stderr)


if __name__ == "__main__":
    unittest.main()
