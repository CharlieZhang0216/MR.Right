#!/usr/bin/env python3
"""Offline shell integration tests; all fixtures stay inside the workspace.

Run: python3 scripts/test_backup_tools.py
Fixtures are retained deliberately; no database, Docker, or real backup access.
"""

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
WORKSPACE = REPO.parent
BACKUP = REPO / "deploy/backup/backup.sh"
RESTORE = REPO / "deploy/backup/restore.sh"
ARCHIVE = b"mock custom archive\n"
TARGET = "mrr_restore_test_New_123"

MOCK_PROGRAM = r'''
import json
import os
from pathlib import Path
import re
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
state = Path(os.environ["MOCK_STATE"])
with (state / "calls.jsonl").open("a", encoding="utf-8") as log:
    log.write(json.dumps({"tool": name, "args": args}) + "\n")


def option(flag):
    return args[args.index(flag) + 1]


def database(target):
    # Even a broken shell script cannot cause mock writes outside its sandbox.
    if not re.fullmatch(r"mrr_restore_test_[A-Za-z0-9_]{1,46}", target):
        sys.exit(90)
    return state / "databases" / target


if name == "date":
    print("20261124T010203Z")
elif name == "pg_dump":
    failed = os.environ.get("MOCK_DUMP_FAIL") == "1"
    sys.stdout.buffer.write(b"partial archive\n" if failed else b"mock custom archive\n")
    sys.exit(7 if failed else 0)
elif name == "pg_restore":
    archive = Path(args[-1])
    if "--list" in args:
        if os.environ.get("MOCK_TOC_FAIL") == "1" or archive.read_bytes() != b"mock custom archive\n":
            sys.exit(8)
        print("; mock TOC")
    else:
        marker = database(option("-d"))
        if not marker.is_file():
            sys.exit(9)
        failed = os.environ.get("MOCK_RESTORE_FAIL") == "1"
        with marker.open("ab") as output:
            output.write(b"partial restore\n" if failed else b"restored\n")
        sys.exit(10 if failed else 0)
elif name == "psql":
    db = option("-d")
    phase = "maintenance" if db == "postgres" else "target"
    if os.environ.get("MOCK_PSQL_FAIL") == phase:
        sys.exit(11)
    if phase == "maintenance":
        query = args[-1]
        match = re.fullmatch(r"SELECT 1 FROM pg_database WHERE datname = '([A-Za-z0-9_]+)';", query)
        if not match:
            sys.exit(12)
        marker = database(match.group(1))
        result = os.environ.get("MOCK_QUERY_RESULT", "1" if marker.exists() else "")
        if result:
            print(result)
    else:
        if not database(db).is_file() or args[-1] != "SELECT 1;":
            sys.exit(13)
        print(os.environ.get("MOCK_CONNECT_RESULT", "1"))
elif name == "createdb":
    if os.environ.get("MOCK_CREATE_FAIL") == "1":
        sys.exit(14)
    if args[-2] != "--":
        sys.exit(15)
    marker = database(args[-1])
    try:
        with marker.open("xb") as output:
            output.write(b"created\n")
    except FileExistsError:
        sys.exit(16)
    if os.environ.get("MOCK_CREATE_RACE") == "1":
        sys.exit(17)
else:
    sys.exit(99)
'''


class BackupToolsTests(unittest.TestCase):
    @staticmethod
    def exclusive_write(path, content, mode=0o600):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "wb") as output:
            output.write(content)

    @classmethod
    def setUpClass(cls):
        os.umask(0o077)
        cls.sandbox = Path(tempfile.mkdtemp(prefix="mrr-backup-tools-tests-", dir=WORKSPACE))
        cls.bin = cls.sandbox / "mock-bin"
        cls.bin.mkdir()
        program = (f"#!{sys.executable}\n" + MOCK_PROGRAM).encode()
        for name in ("pg_dump", "pg_restore", "psql", "createdb", "date"):
            cls.exclusive_write(cls.bin / name, program, 0o700)
        print(f"Retained mock fixtures: {cls.sandbox}", flush=True)

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix=self._testMethodName + "-", dir=self.sandbox))
        self.archives = self.root / "backup archives"
        self.archives.mkdir()
        self.state = self.root / "mock-state"
        self.state.mkdir()
        self.databases = self.state / "databases"
        self.databases.mkdir()
        home = self.root / "mock-home"
        home.mkdir()
        self.env = {
            "PATH": str(self.bin) + os.pathsep + os.defpath,
            "HOME": str(home),
            "LC_ALL": "C",
            "PGHOST": "mock.invalid",
            "PGPORT": "6543",
            "PGUSER": "mock_user",
            "PGPASSWORD": "mock_password",
            "PGDB": "mock_source",
            "PGPASSFILE": str(home / "unused-pgpass"),
            "PGSERVICEFILE": str(home / "unused-pgservice"),
            "BACKUP_DIR": str(self.archives),
            "BACKUP_INTERVAL": "0",
            "BACKUP_KEEP": "14",
            "MOCK_STATE": str(self.state),
        }

    def run_tool(self, script, *args, **overrides):
        return subprocess.run(
            ["/bin/sh", str(script), *args],
            env={**self.env, **overrides},
            cwd=WORKSPACE,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def fixture(self, name="source.dump", content=ARCHIVE):
        path = self.archives / name
        self.exclusive_write(path, content)
        return path

    def calls(self):
        path = self.state / "calls.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines()]

    def tool_calls(self, name):
        return [call["args"] for call in self.calls() if call["tool"] == name]

    def published(self):
        return sorted(self.archives.glob("mrright-*.dump"))

    def staged(self):
        return sorted(self.archives.glob(".mrright-*/*.dump"))

    def assert_failed(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def assert_no_creation(self):
        self.assertEqual(self.tool_calls("createdb"), [])
        self.assertEqual(list(self.databases.iterdir()), [])
        self.assertTrue(all("--list" in args for args in self.tool_calls("pg_restore")))

    def install_link_mock(self, kind):
        mock_bin = self.root / "link-mock-bin"
        mock_bin.mkdir()
        code = f'''#!{sys.executable}
import os
from pathlib import Path
import sys
source = Path(sys.argv[1])
destination = Path(sys.argv[2]) / source.name
kind = {kind!r}
if kind == "fail":
    sys.exit(18)
if kind == "file":
    with destination.open("xb") as output:
        output.write(b"existing archive\\n")
elif kind == "directory":
    destination.mkdir()
elif kind == "symlink":
    destination.symlink_to(source)
os.execv("/bin/ln", ["/bin/ln", *sys.argv[1:]])
'''
        self.exclusive_write(mock_bin / "ln", code.encode(), 0o700)
        self.env["PATH"] = str(mock_bin) + os.pathsep + self.env["PATH"]

    def test_backup_success_exclusive_private_and_toc_before_publication(self):
        result = self.run_tool(BACKUP)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.published()), 1)
        self.assertEqual(len(self.staged()), 1)
        published, staged = self.published()[0], self.staged()[0]
        self.assertEqual(published.read_bytes(), ARCHIVE)
        self.assertEqual(published.stat().st_ino, staged.stat().st_ino)
        self.assertEqual(stat.S_IMODE(published.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(staged.parent.stat().st_mode), 0o700)
        self.assertEqual(self.tool_calls("pg_restore"), [["--list", str(staged)]])
        self.assertEqual([c["tool"] for c in self.calls()], ["date", "pg_dump", "pg_restore"])

    def test_dump_refuses_preexisting_staging_file(self):
        staging = self.archives / ".mrright-20261124T010203Z.reserved"
        staging.mkdir()
        archive = staging / "mrright-20261124T010203Z-reserved.dump"
        self.exclusive_write(archive, b"existing staged archive\n")
        mock_bin = self.root / "staging-mock-bin"
        mock_bin.mkdir()
        code = f"#!{sys.executable}\nprint({str(staging)!r})\n"
        self.exclusive_write(mock_bin / "mktemp", code.encode(), 0o700)
        self.env["PATH"] = str(mock_bin) + os.pathsep + self.env["PATH"]
        self.assert_failed(self.run_tool(BACKUP))
        self.assertEqual(archive.read_bytes(), b"existing staged archive\n")
        self.assertEqual(self.published(), [])
        self.assertEqual(self.tool_calls("pg_dump"), [])
        self.assertEqual(self.tool_calls("pg_restore"), [])

    def test_dump_failure_retains_partial_without_publication(self):
        old = self.fixture("mrright-old.dump", b"old archive\n")
        result = self.run_tool(BACKUP, MOCK_DUMP_FAIL="1")
        self.assert_failed(result)
        self.assertEqual(self.published(), [old])
        self.assertEqual(old.read_bytes(), b"old archive\n")
        self.assertEqual(self.staged()[0].read_bytes(), b"partial archive\n")
        self.assertEqual(self.tool_calls("pg_restore"), [])

    def test_toc_failure_retains_unpublished_archive(self):
        result = self.run_tool(BACKUP, MOCK_TOC_FAIL="1")
        self.assert_failed(result)
        self.assertEqual(self.published(), [])
        self.assertEqual(self.staged()[0].read_bytes(), ARCHIVE)

    def test_scheduler_dump_failure_is_not_masked_by_conditional(self):
        result = self.run_tool(BACKUP, BACKUP_INTERVAL="1", MOCK_DUMP_FAIL="1")
        self.assert_failed(result)
        self.assertEqual(self.published(), [])
        self.assertEqual(self.tool_calls("pg_restore"), [])
        self.assertEqual(self.staged()[0].read_bytes(), b"partial archive\n")

    def test_scheduler_toc_failure_exits_nonzero(self):
        result = self.run_tool(BACKUP, BACKUP_INTERVAL="1", MOCK_TOC_FAIL="1")
        self.assert_failed(result)
        self.assertEqual(self.published(), [])

    def test_same_second_backups_never_overwrite(self):
        first = self.run_tool(BACKUP)
        self.assertEqual(first.returncode, 0, first.stderr)
        initial = self.published()[0]
        inode = initial.stat().st_ino
        second = self.run_tool(BACKUP)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(len(self.published()), 2)
        self.assertEqual(initial.stat().st_ino, inode)
        self.assertEqual(initial.read_bytes(), ARCHIVE)
        self.assertTrue(all("20261124T010203Z" in p.name for p in self.published()))

    def test_concurrent_same_second_backups_are_unique(self):
        processes = [subprocess.Popen(
            ["/bin/sh", str(BACKUP)], env=self.env, cwd=WORKSPACE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) for _ in range(4)]
        for process in processes:
            stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, stdout + stderr)
        self.assertEqual(len(self.published()), 4)
        self.assertEqual(len({p.stat().st_ino for p in self.published()}), 4)
        self.assertTrue(all(p.read_bytes() == ARCHIVE for p in self.published()))

    def test_retention_threshold_only_warns_and_keeps_old_archives(self):
        old = [self.fixture(f"mrright-old-{i}.dump", f"old-{i}".encode()) for i in range(3)]
        result = self.run_tool(BACKUP, BACKUP_KEEP="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.published()), 4)
        for i, path in enumerate(old):
            self.assertEqual(path.read_bytes(), f"old-{i}".encode())
        self.assertIn("advisory", result.stdout)
        self.assertIn("all backups retained", result.stdout)

    def test_invalid_backup_numeric_settings_fail_before_dump(self):
        for key, value in (("BACKUP_KEEP", "0"), ("BACKUP_KEEP", "-1"),
                           ("BACKUP_KEEP", "1:2"), ("BACKUP_KEEP", "1000000000"),
                           ("BACKUP_INTERVAL", "-1"), ("BACKUP_INTERVAL", "1:2"),
                           ("BACKUP_INTERVAL", "1.5"), ("BACKUP_INTERVAL", "１０")):
            with self.subTest(key=key, value=value):
                self.assert_failed(self.run_tool(BACKUP, **{key: value}))
        self.assertEqual(self.calls(), [])
        self.assertEqual(list(self.archives.iterdir()), [])

    def test_publication_failure_retains_staging(self):
        self.install_link_mock("fail")
        self.assert_failed(self.run_tool(BACKUP))
        self.assertEqual(self.published(), [])
        self.assertEqual(self.staged()[0].read_bytes(), ARCHIVE)

    def test_publication_race_does_not_overwrite_existing_file(self):
        self.install_link_mock("file")
        self.assert_failed(self.run_tool(BACKUP))
        self.assertEqual(self.published()[0].read_bytes(), b"existing archive\n")
        self.assertEqual(self.staged()[0].read_bytes(), ARCHIVE)

    def test_publication_race_does_not_publish_inside_existing_directory(self):
        self.install_link_mock("directory")
        self.assert_failed(self.run_tool(BACKUP))
        self.assertEqual(list(self.published()[0].iterdir()), [])
        self.assertEqual(self.staged()[0].read_bytes(), ARCHIVE)

    def test_publication_race_does_not_replace_existing_symlink(self):
        self.install_link_mock("symlink")
        self.assert_failed(self.run_tool(BACKUP))
        self.assertTrue(self.published()[0].is_symlink())
        self.assertEqual(self.staged()[0].read_bytes(), ARCHIVE)

    def test_restore_requires_exactly_two_explicit_arguments(self):
        archive = self.fixture()
        for args in ((), (archive.name,), (archive.name, TARGET, "extra"), (archive.name, "")):
            with self.subTest(args=args):
                self.assert_failed(self.run_tool(RESTORE, *args))
        self.assertEqual(self.calls(), [])
        self.assert_no_creation()

    def test_restore_rejects_production_and_non_test_targets(self):
        archive = self.fixture()
        for target in ("mrright", "postgres", "template0", "mrright_restore_test",
                       "mrr_restore_test_", "other_test_db", "MRR_restore_test_x"):
            with self.subTest(target=target):
                self.assert_failed(self.run_tool(RESTORE, archive.name, target))
        self.assertEqual(self.calls(), [])
        self.assert_no_creation()

    def test_restore_rejects_injection_non_ascii_and_overlong_targets(self):
        archive = self.fixture()
        for suffix in ("x'; SELECT 1; --", 'x"; SELECT 1; --', "x/y", "x\\y", "x-y",
                       "x y", "x\ny", "$(touch injected)", "中文", "é", "Ａ", "a" * 47):
            with self.subTest(suffix=suffix):
                self.assert_failed(self.run_tool(RESTORE, archive.name, "mrr_restore_test_" + suffix))
        self.assertEqual(self.calls(), [])
        self.assert_no_creation()

    def test_restore_rejects_non_basename_and_option_archive_names(self):
        for name in ("../source.dump", "/source.dump", "sub/source.dump", "source.dump.tmp",
                     ".dump", "-source.dump", "source dump.dump", "源.dump", "a" * 256 + ".dump"):
            with self.subTest(name=name):
                self.assert_failed(self.run_tool(RESTORE, name, TARGET))
        self.assertEqual(self.calls(), [])
        self.assert_no_creation()

    def test_restore_rejects_missing_archive(self):
        self.assert_failed(self.run_tool(RESTORE, "missing.dump", TARGET))
        self.assertEqual(self.calls(), [])
        self.assert_no_creation()

    def test_restore_rejects_missing_backup_directory(self):
        self.assert_failed(self.run_tool(RESTORE, "source.dump", TARGET,
                                         BACKUP_DIR=str(self.root / "absent")))
        self.assertEqual(self.calls(), [])
        self.assert_no_creation()

    def test_restore_rejects_empty_archive(self):
        archive = self.fixture(content=b"")
        self.assert_failed(self.run_tool(RESTORE, archive.name, TARGET))
        self.assertEqual(self.calls(), [])
        self.assert_no_creation()

    def test_restore_rejects_directory_archive(self):
        archive = self.archives / "directory.dump"
        archive.mkdir()
        self.assert_failed(self.run_tool(RESTORE, archive.name, TARGET))
        self.assertEqual(self.calls(), [])
        self.assert_no_creation()

    def test_restore_rejects_symlink_inside_backup_directory(self):
        archive = self.fixture()
        link = self.archives / "link.dump"
        link.symlink_to(archive)
        self.assert_failed(self.run_tool(RESTORE, link.name, TARGET))
        self.assertEqual(self.calls(), [])
        self.assert_no_creation()

    def test_restore_rejects_symlink_escape_within_mock_sandbox(self):
        outside = self.root / "outside.dump"
        self.exclusive_write(outside, ARCHIVE)
        link = self.archives / "escape.dump"
        link.symlink_to(outside)
        self.assert_failed(self.run_tool(RESTORE, link.name, TARGET))
        self.assertEqual(self.calls(), [])
        self.assertEqual(outside.read_bytes(), ARCHIVE)
        self.assert_no_creation()

    def test_restore_toc_failure_prevents_database_connection(self):
        archive = self.fixture()
        self.assert_failed(self.run_tool(RESTORE, archive.name, TARGET, MOCK_TOC_FAIL="1"))
        self.assertEqual(self.tool_calls("psql"), [])
        self.assert_no_creation()

    def test_restore_maintenance_connection_failure_prevents_creation(self):
        archive = self.fixture()
        self.assert_failed(self.run_tool(RESTORE, archive.name, TARGET, MOCK_PSQL_FAIL="maintenance"))
        self.assert_no_creation()

    def test_restore_unexpected_existence_result_fails_closed(self):
        archive = self.fixture()
        self.assert_failed(self.run_tool(RESTORE, archive.name, TARGET, MOCK_QUERY_RESULT="garbage"))
        self.assert_no_creation()

    def test_restore_existing_target_is_preserved_and_refused(self):
        archive = self.fixture()
        marker = self.databases / TARGET
        self.exclusive_write(marker, b"existing database\n")
        self.assert_failed(self.run_tool(RESTORE, archive.name, TARGET))
        self.assertEqual(marker.read_bytes(), b"existing database\n")
        self.assertEqual(self.tool_calls("createdb"), [])
        self.assertTrue(all("--list" in args for args in self.tool_calls("pg_restore")))

    def test_restore_creation_failure_does_not_restore(self):
        archive = self.fixture()
        self.assert_failed(self.run_tool(RESTORE, archive.name, TARGET, MOCK_CREATE_FAIL="1"))
        self.assertEqual(list(self.databases.iterdir()), [])
        self.assertTrue(all("--list" in args for args in self.tool_calls("pg_restore")))

    def test_restore_concurrent_creation_is_refused_and_database_retained(self):
        archive = self.fixture()
        self.assert_failed(self.run_tool(RESTORE, archive.name, TARGET, MOCK_CREATE_RACE="1"))
        self.assertEqual((self.databases / TARGET).read_bytes(), b"created\n")
        self.assertTrue(all("--list" in args for args in self.tool_calls("pg_restore")))

    def test_restore_new_database_connection_failure_retains_database(self):
        archive = self.fixture()
        result = self.run_tool(RESTORE, archive.name, TARGET, MOCK_PSQL_FAIL="target")
        self.assert_failed(result)
        self.assertEqual((self.databases / TARGET).read_bytes(), b"created\n")
        self.assertTrue(all("--list" in args for args in self.tool_calls("pg_restore")))

    def test_restore_unexpected_new_connection_result_retains_database(self):
        archive = self.fixture()
        self.assert_failed(self.run_tool(RESTORE, archive.name, TARGET, MOCK_CONNECT_RESULT="0"))
        self.assertEqual((self.databases / TARGET).read_bytes(), b"created\n")
        self.assertTrue(all("--list" in args for args in self.tool_calls("pg_restore")))

    def test_restore_failure_is_nonzero_and_retains_new_database(self):
        archive = self.fixture()
        result = self.run_tool(RESTORE, archive.name, TARGET, MOCK_RESTORE_FAIL="1")
        self.assert_failed(result)
        self.assertEqual((self.databases / TARGET).read_bytes(), b"created\npartial restore\n")
        self.assertEqual(archive.read_bytes(), ARCHIVE)
        self.assertIn("new database retained", result.stderr)
        self.assertIn("--exit-on-error", self.tool_calls("pg_restore")[-1])

    def test_restore_new_test_database_success_and_safe_connection_options(self):
        archive = self.fixture()
        result = self.run_tool(RESTORE, archive.name, TARGET)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.databases / TARGET).read_bytes(), b"created\nrestored\n")
        self.assertEqual(archive.read_bytes(), ARCHIVE)
        self.assertEqual([c["tool"] for c in self.calls()],
                         ["pg_restore", "psql", "createdb", "psql", "pg_restore"])
        created = self.tool_calls("createdb")[0]
        self.assertEqual(created[-2:], ["--", TARGET])
        self.assertIn("--maintenance-db=postgres", created)
        self.assertIn("--template=template0", created)
        for args in self.tool_calls("psql"):
            self.assertIn("-X", args)
            self.assertIn("ON_ERROR_STOP=1", args)
            self.assertNotIn("CREATE", args[-1].upper())
            self.assertNotIn("DROP", args[-1].upper())
        connections = self.tool_calls("psql") + [created, self.tool_calls("pg_restore")[-1]]
        for args in connections:
            self.assertEqual(args[args.index("-p") + 1], "6543")
            self.assertEqual(args[args.index("-h") + 1], "mock.invalid")
            self.assertEqual(args[args.index("-U") + 1], "mock_user")
            self.assertIn("-w", args)
        restoring = self.tool_calls("pg_restore")[-1]
        self.assertIn("--exit-on-error", restoring)
        self.assertTrue({"--clean", "--if-exists", "--create", "-c", "-C"}.isdisjoint(restoring))

    def test_restore_accepts_exact_identifier_length_limit(self):
        archive = self.fixture()
        target = "mrr_restore_test_" + "A" * 46
        self.assertEqual(len(target), 63)
        result = self.run_tool(RESTORE, archive.name, target)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.databases / target).read_bytes(), b"created\nrestored\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
