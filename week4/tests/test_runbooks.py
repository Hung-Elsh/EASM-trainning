# Node 6 tests: runbooks are data, linked from finding rules, and kept honest by tests.
# Run from week4/:   python3 -m unittest discover tests
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "python"))
from runbooks import RUNBOOK_DIR, load_index, runbook_file, runbook_link

WEEK2_RULES = Path(__file__).resolve().parents[2] / "week2" / "rules" / "rules.json"

# The three families node 6 covers. A new rule in one of them needs a runbook before the build passes.
REQUIRED = {
    "headers": ["web-missing-security-headers", "web-cookie-no-httponly", "web-cors-wildcard",
                "web-version-disclosure", "tls-missing-hsts"],
    "tls": ["tls-cert-expired", "tls-cert-self-signed", "tls-old-protocol", "tls-weak-ciphers"],
    "db": ["mysql-empty-password", "redis-no-auth", "mongodb-no-auth", "memcached-no-auth", "memcached-udp",
           "elasticsearch-no-auth", "postgres-exposed", "mssql-exposed", "etcd-no-auth"],
}
HEADINGS = ["Trigger", "Impact", "Confirm", "Fix", "Verify", "Check for compromise"]
# Confirm must only read. Upper-case words are database/cache commands; -X is curl's method flag.
WRITES = [r"\bCONFIG SET\b", r"\bSET\b", r"\bDEL\b", r"\bFLUSHALL\b", r"\bFLUSHDB\b", r"\bDROP\b",
          r"\bDELETE\b", r"\bINSERT\b", r"\bUPDATE\b", r"-X\s*(POST|PUT|PATCH|DELETE)", r"\betcdctl\b.*\bput\b"]


def sections(markdown):
    """{"## heading": [its "### " headings in order], ...} plus each section's text."""
    out, current = {}, None
    for line in markdown.splitlines():
        if line.startswith("## "):
            current = line[3:].strip()
            out[current] = {"headings": [], "text": []}
        elif current is not None:
            if line.startswith("### "):
                out[current]["headings"].append(line[4:].strip())
            out[current]["text"].append(line)
    return out


def confirm_text(section_lines):
    """The lines under "### Confirm", up to the next "### " heading."""
    lines, inside = [], False
    for line in section_lines:
        if line.startswith("### "):
            inside = line[4:].strip() == "Confirm"
            continue
        if inside:
            lines.append(line)
    return "\n".join(lines)


class IndexTest(unittest.TestCase):

    def setUp(self):
        self.index = load_index()

    def test_every_required_rule_has_an_entry(self):
        missing = [r for rules in REQUIRED.values() for r in rules if r not in self.index]
        self.assertEqual([], missing)

    def test_every_entry_names_a_real_week2_rule(self):
        with open(WEEK2_RULES, encoding="utf-8") as fh:
            real = {r["id"] for r in json.load(fh)["rules"]}
        self.assertEqual([], sorted(r for r in self.index if r not in real))     # a renamed rule fails here

    def test_every_entry_points_to_an_existing_file_and_heading(self):
        for rule, target in self.index.items():
            file_name, _, anchor = target.partition("#")
            self.assertEqual(rule, anchor, target)                                # anchor = rule id
            path = RUNBOOK_DIR / file_name
            self.assertTrue(path.is_file(), target)
            self.assertIn(anchor, sections(path.read_text(encoding="utf-8")), target)


class ContentTest(unittest.TestCase):

    def all_sections(self):
        found = {}
        for path in sorted(RUNBOOK_DIR.glob("*.md")):
            for name, sec in sections(path.read_text(encoding="utf-8")).items():
                found[name] = sec
        return found

    def test_every_section_has_the_six_headings_in_order(self):
        for name, sec in self.all_sections().items():
            self.assertEqual(HEADINGS, sec["headings"], name)

    def test_confirm_steps_only_read(self):
        for name, sec in self.all_sections().items():
            text = confirm_text(sec["text"])
            for pattern in WRITES:
                self.assertIsNone(re.search(pattern, text), f"{name}: Confirm matches {pattern}")

    def test_the_redis_runbook_covers_the_real_attack_paths(self):
        redis = self.all_sections()["redis-no-auth"]
        body = "\n".join(redis["text"])
        self.assertIn("PING", confirm_text(redis["text"]))
        for clue in ("dir", "dbfilename", "replication", "MODULE"):                  # check 6.1 Q3
            self.assertIn(clue, body, clue)


class LookupTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "runbooks"
        self.root.mkdir()
        (self.root / "db.md").write_text("## redis-no-auth\n")
        (Path(self.tmp.name) / "secret.env").write_text("API_KEY=x\n")
        self.index = {"redis-no-auth": "db.md#redis-no-auth",
                      "evil": "../secret.env#x",             # a bad entry must still not escape the folder
                      "gone": "missing.md#gone"}

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_known_rule_gives_its_file(self):
        self.assertEqual((self.root / "db.md").resolve(), runbook_file("redis-no-auth", self.index, root=self.root))

    def test_unknown_rules_and_paths_give_none(self):
        for rule in ("nope", "db.md", "../secret.env", "../../week2/.env"):
            self.assertIsNone(runbook_file(rule, self.index, root=self.root), rule)

    def test_an_index_entry_outside_the_folder_gives_none(self):
        self.assertIsNone(runbook_file("evil", self.index, root=self.root))

    def test_an_entry_whose_file_is_missing_gives_none(self):
        self.assertIsNone(runbook_file("gone", self.index, root=self.root))

    def test_link(self):
        self.assertEqual("/runbooks/redis-no-auth", runbook_link("redis-no-auth", self.index))
        self.assertIsNone(runbook_link("web-sql-injection", self.index))


if __name__ == "__main__":
    unittest.main()
