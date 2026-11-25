#!/usr/bin/env python3
"""Isolated dev.sh regression tests; all external commands use local mocks."""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "dev.sh"
WORKSPACE = SOURCE.parent.parent
NETWORKS = {
    "mrright-runner-net": "bridge true",
    "mrright-range-net": "bridge true",
    "mrright-control-net": "bridge true",
    "mrright-egress-net": "bridge false",
}
INTERNAL = "i" * 48
EGRESS = "e" * 64
TASK_ID = "12345678-1234-4567-89ab-123456789abc"
OTHER_TASK_ID = "87654321-4321-4567-89ab-123456789abc"
RUNNER_ID = "abc123" + "0" * 58
OTHER_RUNNER_ID = "def456" + "0" * 58


def runner_fixture(container_id=RUNNER_ID, task_id=TASK_ID):
    return {
        "Id": container_id, "Name": "/mrr-" + task_id.replace("-", "")[:12],
        "Config": {
            "Image": "mrright-runner:latest", "Entrypoint": ["/usr/local/bin/runner"],
            "Env": ["MRRIGHT_TASK_ID=" + task_id, "MRRIGHT_SERVER=http://egress:8792",
                    "MRRIGHT_INTERNAL_TOKEN=" + INTERNAL,
                    "HTTP_PROXY=http://" + task_id + ":" + INTERNAL + "@egress:8791"],
        },
        "NetworkSettings": {"Networks": {"mrright-runner-net": {}}},
    }


# 链路自检夹具: compose 的服务/别名定义与对应容器 inspect 结果。
# 用真实 compose 的拓扑形状(列表式 + 显式 aliases 两种写法都要覆盖)。
COMPOSE_FIXTURE = """services:
  postgres:
    image: postgres:16-alpine
    container_name: mrright-pg
    networks:
      - mrright-control-net
  server:
    image: mrright-server:latest
    container_name: mrright-server
    networks:
      - mrright-control-net
      - mrright-egress-net   # 行内注释必须被忽略
  egress:
    image: mrright-runner:latest
    container_name: mr-egress
    networks:
      mrright-runner-net:
        aliases: [egress]
      mrright-control-net:
        aliases: [egress]
      mrright-egress-net:
        aliases: [egress]
  range:
    image: mrright-range:latest
    container_name: mr-range
    profiles: [demo]
    networks:
      mrright-range-net:
        aliases: [mr-range]

networks:
  mrright-control-net:
    name: mrright-control-net
"""


def service_fixture(container, networks, running=True):
    return {
        "Id": "0" * 64, "Name": "/" + container,
        "State": {"Running": running},
        "Config": {"Image": "unused"},
        "NetworkSettings": {"Networks": networks},
    }


def stack_containers(server_aliases=("server",), egress_aliases=("egress",),
                     pg_aliases=("postgres",), server_running=True):
    return {
        "mrright-pg": service_fixture("mrright-pg", {
            "mrright-control-net": {"Aliases": list(pg_aliases)}}),
        "mrright-server": service_fixture("mrright-server", {
            "mrright-control-net": {"Aliases": list(server_aliases)},
            "mrright-egress-net": {"Aliases": list(server_aliases)}}, server_running),
        "mr-egress": service_fixture("mr-egress", {
            "mrright-runner-net": {"Aliases": list(egress_aliases)},
            "mrright-control-net": {"Aliases": list(egress_aliases)},
            "mrright-egress-net": {"Aliases": list(egress_aliases)}}),
    }


MOCK_PROGRAM = r'''
import json
import os
from pathlib import Path
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
root = Path(os.environ["MOCK_ROOT"])
if Path.cwd() != root:
    sys.exit(98)
event = {"tool": name, "args": args}
if name == "docker":
    internal = os.environ.get("MRRIGHT_INTERNAL_TOKEN", "")
    egress = os.environ.get("MRRIGHT_EGRESS_TOKEN", "")
    event["credentials_valid"] = len(internal) >= 32 and len(egress) >= 32 and internal != egress
    event["internal_matches"] = internal == os.environ.get("MOCK_EXPECT_INTERNAL", internal)
    event["egress_matches"] = egress == os.environ.get("MOCK_EXPECT_EGRESS", egress)
    event["goproxy"] = os.environ.get("GOPROXY")
    event["buildx"] = os.environ.get("BUILDX_CONFIG")
log = root / "calls.jsonl"
with log.open("a") as file:
    file.write(json.dumps(event) + "\n")
calls = [json.loads(line) for line in log.read_text().splitlines()]

def fail(variable):
    if os.environ.get(variable) == "1":
        sys.exit(67)

if name == "docker":
    # Even a regression must never reach a real daemon or destructive command.
    if not args or args[0] in ("rm", "prune", "kill", "volume", "container"):
        sys.exit(99)
    if args[:2] == ["network", "ls"]:
        fail("MOCK_FAIL_NETWORK_LS")
        print("\n".join(json.loads(os.environ["MOCK_NETWORKS"])))
    elif args[:2] == ["network", "inspect"]:
        fail("MOCK_FAIL_INSPECT")
        print(json.loads(os.environ["MOCK_NETWORKS"])[args[2]])
    elif args[0] == "network":
        sys.exit(99)
    elif args[0] == "build":
        count = sum(c["tool"] == "docker" and c["args"][0] == "build" for c in calls)
        if count == int(os.environ.get("MOCK_FAIL_BUILD_AT", "0")):
            sys.exit(67)
    elif args[0] == "compose":
        if "down" in args or "rm" in args or "--remove-orphans" in args or "-v" in args:
            sys.exit(99)
        if args[-1] == "stop":
            fail("MOCK_FAIL_COMPOSE_STOP")
            # The actual compose file requires egress interpolation even for stop.
            if not internal or not egress:
                sys.exit(66)
        elif args[-2:] == ["up", "-d"]:
            fail("MOCK_FAIL_COMPOSE_UP")
            if not event["credentials_valid"] or not event["internal_matches"] or not event["egress_matches"]:
                sys.exit(66)
        else:
            sys.exit(99)
    elif args[0] == "ps":
        fail("MOCK_FAIL_PS")
        print(os.environ.get("MOCK_RUNNERS", ""))
    elif args[0] == "inspect":
        if args[:3] != ["inspect", "--type", "container"] or len(args) != 4:
            sys.exit(99)
        count = sum(c["tool"] == "docker" and c["args"][0] == "inspect" for c in calls)
        if (os.environ.get("MOCK_FAIL_CONTAINER_INSPECT") == "1"
                or count == int(os.environ.get("MOCK_FAIL_CONTAINER_INSPECT_AT", "0"))):
            print(os.environ.get("MOCK_INSPECT_STDERR", "mock inspect failure"), file=sys.stderr)
            sys.exit(67)
        if "MOCK_INSPECT_OUTPUT" in os.environ:
            print(os.environ["MOCK_INSPECT_OUTPUT"])
        else:
            containers = json.loads(os.environ["MOCK_CONTAINERS"])
            if args[3] not in containers:
                sys.exit(67)
            print(json.dumps([containers[args[3]]]))
    elif args[0] == "stop":
        fail("MOCK_FAIL_STOP")
    elif args[0] == "logs":
        fail("MOCK_FAIL_LOGS")
    elif args[0] == "run":
        fail("MOCK_FAIL_GID")
        print(os.environ.get("MOCK_GID", "0"))
    else:
        sys.exit(99)
elif name == "curl":
    count = sum(c["tool"] == "curl" for c in calls)
    sys.exit(0 if count >= int(os.environ.get("MOCK_CURL_READY_AT", "1")) else 22)
elif name == "sleep":
    pass
elif name == "date":
    print("2026-01-02T03:04:05Z")
elif name == "git":
    print("abc1234")
elif name == "dirname":
    print(str(Path(args[0]).parent))
elif name == "tr":
    if args != ["-d", "[:space:]"]:
        sys.exit(99)
    sys.stdout.write("".join(sys.stdin.read().split()))
elif name == "mkdir":
    if args != ["-p", "data", "logs"]:
        sys.exit(99)
    for directory in args[1:]:
        (root / directory).mkdir(exist_ok=True)
elif name == "python3":
    # dev.sh 有多段 python3 heredoc(凭据初始化 / 链路自检)。凭据相关的故障注入
    # 必须只作用于凭据那一段, 否则会把无关的自检也变成失败, 掩盖真实断言。
    stdin_code = sys.stdin.read() if not sys.stdin.isatty() else ""
    # 凭据初始化段与 down 的 runner 身份核验段都属"凭据/身份"关键路径,
    # 故障注入必须命中它们; 链路自检段(读 compose + inspect 别名)不在其列。
    credential_step = "CredentialError" in stdin_code or "def is_runner" in stdin_code
    if credential_step:
        fail("MOCK_FAIL_PYTHON")
    if credential_step and (os.environ.get("MOCK_EXCLUSIVE_RACE") == "1"
            or "MOCK_REPLACE_CREDENTIALS" in os.environ
            or os.environ.get("MOCK_FAIL_PYTHON_AFTER") == "1"):
        code = stdin_code
        if os.environ.get("MOCK_EXCLUSIVE_RACE") == "1":
            original_open = os.open
            def race_open(path, flags, mode=0o777, *, dir_fd=None):
                if flags & os.O_EXCL and not Path(path).exists():
                    winner = "r" * 48 if path == "data/.internal_token" else "s" * 64
                    fd = original_open(path, flags, mode)
                    with os.fdopen(fd, "w") as file:
                        file.write(winner + "\n")
                    raise FileExistsError(path)
                return original_open(path, flags, mode, dir_fd=dir_fd)
            os.open = race_open
        exec(compile(code, "isolated-credential-init", "exec"))
        # Replace validated paths before the shell's capture returns: a deterministic TOCTOU.
        for filename, content in json.loads(os.environ.get("MOCK_REPLACE_CREDENTIALS", "{}")).items():
            replacement = root / ("replacement-" + filename)
            if os.environ.get("MOCK_REPLACE_SYMLINK") == "1":
                target = root / ("target-" + filename)
                target.write_text(content)
                replacement.symlink_to(target)
            else:
                replacement.write_text(content)
            os.replace(replacement, root / "data" / filename)
        fail("MOCK_FAIL_PYTHON_AFTER")
    else:
        # stdin 已被读走: 用 -c 把源码交给真实解释器, 保持 argv/语义不变。
        if args == ["-"] or args[:1] == ["-"]:
            os.execv(sys.executable, [sys.executable, "-c", stdin_code, *args[1:]])
        os.execv(sys.executable, [sys.executable] + args)
elif name == "openssl":
    print("a" * 64)
else:
    # PID tools, chmod, and deletion commands are deliberately unusable.
    sys.exit(99)
'''


class DevScriptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="dev-script-test-", dir=str(WORKSPACE))
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "repo with spaces"
        self.root.mkdir()
        self.script = self.root / "dev.sh"
        shutil.copyfile(SOURCE, self.script)
        (self.root / "VERSION").write_text(" 1.2.3\n")
        compose = self.root / "deploy" / "compose"
        compose.mkdir(parents=True)
        (compose / "docker-compose.yml").write_text(COMPOSE_FIXTURE)
        self.mockbin = self.root / "mockbin"
        self.mockbin.mkdir()
        for tool in ("docker", "curl", "openssl", "date", "sleep", "git", "dirname", "tr",
                     "mkdir", "python3", "kill", "ps", "pgrep", "chmod", "rm", "cat", "head", "xargs"):
            mock = self.mockbin / tool
            mock.write_text("#!" + sys.executable + "\n" + MOCK_PROGRAM)
            mock.chmod(0o755)
        (self.root / "calls.jsonl").write_text("")
        # Do not inherit credentials, Docker context, HOME, or deployment paths.
        self.env = {
            "PATH": str(self.mockbin), "HOME": str(self.root / "home"), "LC_ALL": "C",
            "MOCK_ROOT": str(self.root), "MOCK_NETWORKS": json.dumps(NETWORKS),
            "MOCK_CONTAINERS": json.dumps(dict(stack_containers(),
                                            abc123=runner_fixture(),
                                            def456=runner_fixture(OTHER_RUNNER_ID, OTHER_TASK_ID))),
            "BUILDX_CONFIG": str(self.root / "buildx config"),
        }

    def run_script(self, *args, **overrides):
        env = dict(self.env, **overrides)
        return subprocess.run(["/bin/bash", str(self.script), *args], cwd=str(self.root),
                              env=env, capture_output=True, text=True, timeout=10)

    def calls(self, tool=None, action=None):
        events = [json.loads(line) for line in (self.root / "calls.jsonl").read_text().splitlines()]
        return [event for event in events if (tool is None or event["tool"] == tool)
                and (action is None or event["args"][0] == action)]

    def clear_calls(self):
        (self.root / "calls.jsonl").write_text("")

    def snapshot(self):
        result = {}
        for path in self.root.rglob("*"):
            if path.name == "calls.jsonl":
                continue
            info = path.lstat()
            content = os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None
            result[str(path.relative_to(self.root))] = (stat.S_IMODE(info.st_mode), info.st_mtime_ns, content)
        return result

    def seed_credentials(self, internal=INTERNAL, egress=EGRESS):
        (self.root / "data").mkdir(exist_ok=True)
        for filename, value in ((".internal_token", internal), (".egress_token", egress)):
            if value is not None:
                path = self.root / "data" / filename
                path.write_text(value + "\n")
                path.chmod(0o644)  # Existing permissions must not be rewritten.

    def assert_safe_calls(self):
        for event in self.calls():
            self.assertNotIn(event["tool"], ("kill", "ps", "pgrep", "chmod", "rm", "cat", "head", "xargs"))
            if event["tool"] == "docker":
                self.assertNotIn(event["args"][0], ("rm", "kill", "prune", "volume", "container"))
                self.assertNotEqual(event["args"][:2], ["network", "rm"])
                if event["args"][0] == "compose":
                    self.assertNotIn("down", event["args"])

    def assert_readonly(self, args):
        before = self.snapshot()
        result = self.run_script(*args, MRRIGHT_INTERNAL_TOKEN="", MRRIGHT_EGRESS_TOKEN="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, self.snapshot())
        self.assert_safe_calls()
        self.assertFalse(self.calls("mkdir"))
        self.assertFalse(self.calls("python3"))
        self.assertFalse(self.calls("openssl"))
        self.assertFalse(self.calls("docker", "network"))
        self.assertFalse(self.calls("docker", "run"))
        self.assertFalse(self.calls("curl"))

    def test_bash_syntax(self):
        result = subprocess.run(["/bin/bash", "-n", str(self.script)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_readonly_commands_do_not_initialize_data(self):
        for command in ("build", "logs", "down"):
            for flags in ((), ("--demo",)):
                with self.subTest(command=command, flags=flags):
                    self.clear_calls()
                    self.assert_readonly((command, *flags))
        self.assertFalse((self.root / "data").exists())
        self.assertFalse((self.root / "logs").exists())

    def test_readonly_commands_preserve_existing_files(self):
        self.seed_credentials()
        (self.root / "logs").mkdir()
        (self.root / "logs" / "server.pid").write_text("not-a-pid\n")
        for command in ("build", "logs", "down"):
            for flags in ((), ("--demo",)):
                with self.subTest(command=command, flags=flags):
                    self.clear_calls()
                    self.assert_readonly((command, *flags))

    def test_down_stops_only_exact_prefix_runners(self):
        result = self.run_script("down", MOCK_RUNNERS="abc123 mrr-123456781234\ndef456 mrr-876543214321\n"
                                 "123abc not-mrr-task\n456def mrright-server\n789abc mr-range\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls("docker", "stop")[0]["args"], ["stop", RUNNER_ID, OTHER_RUNNER_ID])
        self.assertEqual([event["args"][-1] for event in self.calls("docker", "inspect")], ["abc123", "def456"])
        self.assertIn("name=^/mrr-", self.calls("docker", "ps")[0]["args"])
        self.assertEqual(self.calls("docker", "compose")[0]["args"],
                         ["compose", "-f", "deploy/compose/docker-compose.yml", "--profile", "demo", "stop"])
        for output in (result.stdout, result.stderr, (self.root / "calls.jsonl").read_text()):
            self.assertNotIn(INTERNAL, output)
            self.assertNotIn("MRRIGHT_TASK_ID=", output)
            self.assertNotIn("HTTP_PROXY=", output)
        self.assert_safe_calls()

    def test_down_with_no_runners_does_not_call_docker_stop(self):
        self.assertEqual(self.run_script("down").returncode, 0)
        self.assertFalse(self.calls("docker", "stop"))

    def test_down_errors_are_nonzero(self):
        for failure in ("MOCK_FAIL_COMPOSE_STOP", "MOCK_FAIL_PS", "MOCK_FAIL_STOP",
                        "MOCK_FAIL_CONTAINER_INSPECT", "MOCK_FAIL_PYTHON", "MOCK_FAIL_PYTHON_AFTER"):
            with self.subTest(failure=failure):
                self.clear_calls()
                result = self.run_script("down", MOCK_RUNNERS="abc123 mrr-123456781234", **{failure: "1"})
                self.assertEqual(result.returncode, 67, result.stderr)
                self.assertNotIn("已停止", result.stdout)
                if failure != "MOCK_FAIL_STOP":
                    self.assertFalse(self.calls("docker", "stop"))
                self.assert_safe_calls()

    def test_malformed_runner_id_is_rejected(self):
        result = self.run_script("down", MOCK_RUNNERS="--bad-id mrr-task")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.calls("docker", "stop"))

    def test_down_preserves_prefix_impostors(self):
        env = runner_fixture()["Config"]["Env"]

        def altered_env(key, value):
            kept = [item for item in env if not item.startswith(key + "=")]
            return kept if value is None else kept + [key + "=" + value]

        mutations = [
            (("Config", "Image"), "busybox:latest"),
            (("Config", "Image"), "mrright-runner:other"),
            (("Name",), "/mrr-backup"),
            (("Name",), "/mrr-123456781234-extra"),
            (("Name",), "/mrr-876543214321"),
            (("Config", "Entrypoint"), ["/bin/sh"]),
            (("Config", "Entrypoint"), ["/usr/local/bin/egress"]),
            (("Config", "Entrypoint"), ["runner"]),
            (("Config", "Entrypoint"), ["/usr/local/bin/runner", "--extra"]),
            (("Config", "Entrypoint"), None),
            (("NetworkSettings", "Networks"), {"mrright-runner-net": {}, "mrright-egress-net": {}}),
            (("NetworkSettings", "Networks"), {"mrright-range-net": {}}),
            (("NetworkSettings", "Networks"), {}),
            (("NetworkSettings",), None),
            (("Config",), None),
            (("Config", "Env"), None),
            (("Config", "Env"), env + ["MRRIGHT_TASK_ID=" + TASK_ID]),
            (("Config", "Env"), env + ["MRRIGHT_SERVER=http://egress:8792"]),
        ]
        for task_id in (None, "not-a-uuid", TASK_ID.replace("-", ""), "{" + TASK_ID + "}",
                        "g" + TASK_ID[1:], OTHER_TASK_ID):
            mutations.append((("Config", "Env"), altered_env("MRRIGHT_TASK_ID", task_id)))
        for server in (None, "http://server:8790", "http://host.docker.internal:8790",
                       "http://egress:8792@evil.invalid", "http://egress:8792/evil",
                       "http://egress:8792.evil.invalid", "https://egress:8792"):
            mutations.append((("Config", "Env"), altered_env("MRRIGHT_SERVER", server)))
        for path, value in mutations:
            with self.subTest(path=path, value=value):
                self.clear_calls()
                impostor = runner_fixture()
                node = impostor
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = value
                before = self.snapshot()
                result = self.run_script(
                    "down", MOCK_RUNNERS="abc123 mrr-123456781234\ndef456 mrr-876543214321",
                    MOCK_CONTAINERS=json.dumps({"abc123": impostor,
                                                "def456": runner_fixture(OTHER_RUNNER_ID, OTHER_TASK_ID)}),
                    MRRIGHT_RELAY="http://evil.invalid", MRRIGHT_SERVER_INTERNAL="http://evil.invalid")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.calls("docker", "stop")[0]["args"], ["stop", OTHER_RUNNER_ID])
                self.assertEqual(before, self.snapshot())
                self.assertNotIn(INTERNAL, result.stdout + result.stderr)
                self.assert_safe_calls()

    def test_down_unmatched_candidates_preserve_credentials_and_containers(self):
        self.seed_credentials("short", "short")
        impostor = runner_fixture()
        impostor["Config"]["Image"] = "busybox:latest"
        before = self.snapshot()
        result = self.run_script("down", MOCK_RUNNERS="abc123 mrr-backup",
                                 MOCK_CONTAINERS=json.dumps({"abc123": impostor}),
                                 MRRIGHT_INTERNAL_TOKEN="", MRRIGHT_EGRESS_TOKEN="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.calls("docker", "stop"))
        self.assertEqual(before, self.snapshot())
        self.assert_safe_calls()

    def test_down_later_inspect_failure_prevents_all_runner_stops(self):
        result = self.run_script("down", MOCK_RUNNERS="abc123 mrr-123456781234\ndef456 mrr-876543214321",
                                 MOCK_FAIL_CONTAINER_INSPECT_AT="2", MOCK_INSPECT_STDERR=INTERNAL)
        self.assertEqual(result.returncode, 67, result.stderr)
        self.assertEqual(len(self.calls("docker", "inspect")), 2)
        self.assertFalse(self.calls("docker", "stop"))
        self.assertNotIn("已停止", result.stdout)
        self.assertNotIn(INTERNAL, result.stdout + result.stderr)
        self.assertNotIn(RUNNER_ID, result.stdout + result.stderr)

    def test_down_malformed_inspection_fails_closed_without_disclosure(self):
        invalid_id = runner_fixture()
        invalid_id["Id"] = "--bad-id"
        wrong_id = runner_fixture(OTHER_RUNNER_ID)
        outputs = ("not JSON " + INTERNAL, "[]", "{}", "null", "[null]",
                   json.dumps([runner_fixture(), runner_fixture()]),
                   json.dumps([invalid_id]), json.dumps([wrong_id]))
        for output in outputs:
            with self.subTest(output_length=len(output)):
                self.clear_calls()
                result = self.run_script("down", MOCK_RUNNERS="abc123 mrr-123456781234",
                                         MOCK_INSPECT_OUTPUT=output)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.calls("docker", "stop"))
                self.assertNotIn("已停止", result.stdout)
                self.assertNotIn(INTERNAL, result.stdout + result.stderr)
                self.assertNotIn("HTTP_PROXY=", result.stdout + result.stderr)

    def test_build_preserves_core_images_and_version_args(self):
        result = self.run_script("build")
        self.assertEqual(result.returncode, 0, result.stderr)
        builds = self.calls("docker", "build")
        self.assertEqual([event["args"][event["args"].index("-t") + 1] for event in builds],
                         ["mrright-runner:latest", "mrright-server:latest"])
        for value in ("MRR_VERSION=1.2.3", "MRR_COMMIT=abc1234", "MRR_BUILT_AT=2026-01-02T03:04:05Z"):
            self.assertIn(value, builds[-1]["args"])
        for event in builds:
            index = event["args"].index("GOPROXY=https://proxy.golang.org,direct")
            self.assertEqual(event["args"][index - 1], "--build-arg")
            self.assertEqual(event["goproxy"], "https://proxy.golang.org,direct")
        self.assertEqual(builds[0]["buildx"], self.env["BUILDX_CONFIG"])

    def test_demo_build_keeps_proxy_arguments_atomic(self):
        proxy = "http://proxy.invalid:8305/path with spaces?x=1&y=2"
        result = self.run_script("build", "--demo", MRR_BUILD_PROXY=proxy, GOPROXY="https://go.invalid,direct")
        self.assertEqual(result.returncode, 0, result.stderr)
        builds = self.calls("docker", "build")
        self.assertEqual(len(builds), 3)
        self.assertIn("mrright-range:latest", builds[1]["args"])
        for event in builds:
            for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
                self.assertIn(key + "=" + proxy, event["args"])
            index = event["args"].index("GOPROXY=https://go.invalid,direct")
            self.assertEqual(event["args"][index - 1], "--build-arg")
            self.assertEqual(event["goproxy"], "https://go.invalid,direct")

    def test_each_build_failure_is_nonzero(self):
        for index in (1, 2, 3):
            with self.subTest(index=index):
                self.clear_calls()
                result = self.run_script("build", "--demo", MOCK_FAIL_BUILD_AT=str(index))
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(len(self.calls("docker", "build")), index)
                self.assertNotIn("构建完成", result.stdout)

    def test_network_mismatch_fails_without_writes_or_destruction(self):
        for name, expected in NETWORKS.items():
            for wrong in ("overlay " + expected.split()[1], "bridge " + ("false" if expected.endswith("true") else "true")):
                with self.subTest(network=name, wrong=wrong):
                    self.clear_calls()
                    before = self.snapshot()
                    result = self.run_script("up", MOCK_NETWORKS=json.dumps(dict(NETWORKS, **{name: wrong})))
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("需要人工迁移", result.stderr)
                    self.assertEqual(before, self.snapshot())
                    self.assertFalse(self.calls("docker", "build"))
                    self.assertFalse(self.calls("docker", "compose"))
                    self.assert_safe_calls()

    def test_network_query_failures_fail_closed(self):
        for failure in ("MOCK_FAIL_NETWORK_LS", "MOCK_FAIL_INSPECT"):
            with self.subTest(failure=failure):
                self.clear_calls()
                before = self.snapshot()
                result = self.run_script("up", **{failure: "1"})
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(before, self.snapshot())
                self.assertFalse(self.calls("docker", "compose"))
                self.assert_safe_calls()

    def test_missing_networks_are_left_to_compose(self):
        result = self.run_script("up", MOCK_NETWORKS="{}", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS)
        self.assertEqual(result.returncode, 0, result.stderr)
        network_calls = self.calls("docker", "network")
        self.assertEqual(len(network_calls), 1)
        self.assertEqual(network_calls[0]["args"][1], "ls")
        self.assert_safe_calls()

    def test_health_timeout_is_nonzero_and_never_reports_started(self):
        result = self.run_script("up", MOCK_CURL_READY_AT="999", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("健康检查超时", result.stderr)
        self.assertNotIn("已启动", result.stdout + result.stderr)
        self.assertEqual(len(self.calls("curl")), 30)
        self.assertEqual(len(self.calls("sleep")), 29)
        for event in self.calls("curl"):
            self.assertIn("--connect-timeout", event["args"])
            self.assertIn("--max-time", event["args"])

    def test_default_up_creates_distinct_private_secrets(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        values = []
        for filename in (".internal_token", ".egress_token"):
            path = self.root / "data" / filename
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            value = path.read_text().strip()
            self.assertGreaterEqual(len(value), 32)
            self.assertNotIn(value, result.stdout + result.stderr)
            values.append(value)
        self.assertNotEqual(*values)
        self.assertTrue((self.root / "logs").is_dir())
        self.assertEqual(len(self.calls("docker", "build")), 2)
        self.assertNotIn("--profile", self.calls("docker", "compose")[0]["args"])
        self.assertIn("已启动", result.stdout)
        self.assert_safe_calls()

    def test_up_demo_keeps_optional_profile(self):
        result = self.run_script("up", "--demo", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.calls("docker", "build")), 3)
        self.assertIn("--profile", self.calls("docker", "compose")[0]["args"])
        self.assertIn("demo", self.calls("docker", "compose")[0]["args"])

    def test_existing_credentials_are_not_overwritten_or_chmodded(self):
        self.seed_credentials()
        before = self.snapshot()
        result = self.run_script("up", MOCK_EXPECT_INTERNAL=INTERNAL, MOCK_EXPECT_EGRESS=EGRESS)
        self.assertEqual(result.returncode, 0, result.stderr)
        after = self.snapshot()
        for path in ("data/.internal_token", "data/.egress_token"):
            self.assertEqual(before[path], after[path])
        self.assertNotIn(INTERNAL, result.stdout + result.stderr)
        self.assertNotIn(EGRESS, result.stdout + result.stderr)
        self.assert_safe_calls()

    def test_environment_overrides_do_not_create_secret_files(self):
        result = self.run_script("up", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS,
                                 MOCK_EXPECT_INTERNAL=INTERNAL, MOCK_EXPECT_EGRESS=EGRESS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list((self.root / "data").iterdir()), [])

    def test_environment_overrides_ignore_and_preserve_existing_credentials(self):
        self.seed_credentials("short", "short")
        before = self.snapshot()
        result = self.run_script("up", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS,
                                 MOCK_EXPECT_INTERNAL=INTERNAL, MOCK_EXPECT_EGRESS=EGRESS)
        self.assertEqual(result.returncode, 0, result.stderr)
        after = self.snapshot()
        for path in ("data/.internal_token", "data/.egress_token"):
            self.assertEqual(before[path], after[path])

    def test_invalid_environment_credentials_are_rejected(self):
        invalid = (("", EGRESS), (INTERNAL, ""), ("short", EGRESS), (INTERNAL, "short"),
                   (INTERNAL, INTERNAL), (" " * 32, EGRESS), (INTERNAL, "a" * 32 + "\n"))
        for internal, egress in invalid:
            with self.subTest(internal_length=len(internal), egress_length=len(egress)):
                self.clear_calls()
                result = self.run_script("up", MRRIGHT_INTERNAL_TOKEN=internal, MRRIGHT_EGRESS_TOKEN=egress)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(list((self.root / "data").iterdir()))
                self.assertFalse(self.calls("docker", "build"))
                self.assertFalse(self.calls("docker", "compose"))

    def test_partial_environment_override_creates_only_missing_secret(self):
        result = self.run_script("up", MRRIGHT_INTERNAL_TOKEN=INTERNAL)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "data" / ".internal_token").exists())
        path = self.root / "data" / ".egress_token"
        self.assertTrue(path.is_file())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertNotEqual(path.read_text().strip(), INTERNAL)

    def test_invalid_saved_credential_is_not_replaced(self):
        self.seed_credentials("short", None)
        before = (self.root / "data" / ".internal_token").read_bytes()
        result = self.run_script("up")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.root / "data" / ".internal_token").read_bytes(), before)
        self.assertFalse((self.root / "data" / ".egress_token").exists())
        self.assertFalse(self.calls("docker", "compose"))

    def test_equal_saved_credentials_are_rejected_without_overwrite(self):
        self.seed_credentials(INTERNAL, INTERNAL)
        before = self.snapshot()
        result = self.run_script("up")
        self.assertNotEqual(result.returncode, 0)
        after = self.snapshot()
        for path in ("data/.internal_token", "data/.egress_token"):
            self.assertEqual(before[path], after[path])

    def test_exclusive_creation_preserves_concurrent_winner(self):
        result = self.run_script("up", MOCK_EXCLUSIVE_RACE="1", MOCK_EXPECT_INTERNAL="r" * 48, MOCK_EXPECT_EGRESS="s" * 64)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "data" / ".internal_token").read_text(), "r" * 48 + "\n")
        self.assertEqual((self.root / "data" / ".egress_token").read_text(), "s" * 64 + "\n")

    def test_validated_credentials_are_not_reread_after_atomic_replacement(self):
        replacements = {".internal_token": "r" * 48 + "\n", ".egress_token": "s" * 64 + "\n"}
        for saved in (True, False):
            with self.subTest(saved=saved):
                self.clear_calls()
                if saved:
                    self.seed_credentials()
                    expected_internal, expected_egress = INTERNAL, EGRESS
                    overrides = {}
                else:
                    for filename in replacements:
                        (self.root / "data" / filename).unlink()
                    expected_internal, expected_egress = "r" * 48, "s" * 64
                    overrides = {"MOCK_EXCLUSIVE_RACE": "1"}
                    replacements = {".internal_token": "t" * 48 + "\n", ".egress_token": "u" * 64 + "\n"}
                result = self.run_script("up", MOCK_REPLACE_CREDENTIALS=json.dumps(replacements),
                                         MOCK_EXPECT_INTERNAL=expected_internal, MOCK_EXPECT_EGRESS=expected_egress,
                                         **overrides)
                self.assertEqual(result.returncode, 0, result.stderr)
                for filename, content in replacements.items():
                    self.assertEqual((self.root / "data" / filename).read_text(), content)
                    self.assertNotIn(content.strip(), result.stdout + result.stderr)
                compose = self.calls("docker", "compose")[0]
                self.assertTrue(compose["internal_matches"])
                self.assertTrue(compose["egress_matches"])
                self.assertNotIn(expected_internal, result.stdout + result.stderr)
                self.assertNotIn(expected_egress, result.stdout + result.stderr)
                self.assert_safe_calls()

    def test_validated_credentials_are_not_reread_after_symlink_swap(self):
        self.seed_credentials()
        replacements = {".internal_token": "r" * 48 + "\nMRRIGHT_EGRESS_TOKEN=" + "s" * 64,
                        ".egress_token": "s" * 64 + "\n"}
        result = self.run_script("up", MOCK_REPLACE_CREDENTIALS=json.dumps(replacements), MOCK_REPLACE_SYMLINK="1",
                                 MOCK_EXPECT_INTERNAL=INTERNAL, MOCK_EXPECT_EGRESS=EGRESS)
        self.assertEqual(result.returncode, 0, result.stderr)
        for filename, content in replacements.items():
            self.assertTrue((self.root / "data" / filename).is_symlink())
            self.assertEqual((self.root / ("target-" + filename)).read_text(), content)
        self.assertNotIn(INTERNAL, result.stdout + result.stderr)
        self.assertNotIn(EGRESS, result.stdout + result.stderr)
        self.assert_safe_calls()

    def test_credential_exports_keep_equals_and_shell_metacharacters_literal(self):
        internal = "=" + INTERNAL + "=$(:>credential-eval-sentinel)\\'\"`*?;=="
        egress = EGRESS + "=\\$()'\"`?*;=="
        self.seed_credentials(internal, egress)
        for saved in (True, False):
            with self.subTest(saved=saved):
                self.clear_calls()
                overrides = {} if saved else {"MRRIGHT_INTERNAL_TOKEN": internal, "MRRIGHT_EGRESS_TOKEN": egress}
                result = self.run_script("up", MOCK_EXPECT_INTERNAL=internal, MOCK_EXPECT_EGRESS=egress, **overrides)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse((self.root / "credential-eval-sentinel").exists())
                self.assertNotIn(internal, result.stdout + result.stderr)
                self.assertNotIn(egress, result.stdout + result.stderr)
                self.assert_safe_calls()

    def test_credential_python_exit_status_is_not_swallowed(self):
        self.seed_credentials()
        for failure in ("MOCK_FAIL_PYTHON", "MOCK_FAIL_PYTHON_AFTER"):
            with self.subTest(failure=failure):
                self.clear_calls()
                result = self.run_script("up", **{failure: "1"})
                self.assertEqual(result.returncode, 67, result.stderr)
                self.assertFalse(self.calls("docker", "build"))
                self.assertFalse(self.calls("docker", "compose"))
                self.assertNotIn("已启动", result.stdout)
                self.assertNotIn(INTERNAL, result.stdout + result.stderr)
                self.assertNotIn(EGRESS, result.stdout + result.stderr)

    def test_saved_secret_symlink_is_rejected_without_touching_target(self):
        self.seed_credentials(None, None)
        target = self.root / "fake-target"
        target.write_text(INTERNAL)
        (self.root / "data" / ".internal_token").symlink_to(target)
        result = self.run_script("up")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(target.read_text(), INTERNAL)
        self.assertFalse((self.root / "data" / ".egress_token").exists())

    def test_gid_probe_errors_are_not_ignored(self):
        for overrides in ({"MOCK_FAIL_GID": "1"}, {"MOCK_GID": "not-a-gid"}):
            with self.subTest(overrides=overrides):
                self.clear_calls()
                result = self.run_script("up", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS, **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.calls("docker", "compose"))
                self.assertNotIn("已启动", result.stdout)

    def test_compose_up_failure_is_nonzero(self):
        result = self.run_script("up", MOCK_FAIL_COMPOSE_UP="1", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.calls("curl"))
        self.assertNotIn("已启动", result.stdout)

    def test_health_retry_can_succeed(self):
        result = self.run_script("up", MOCK_CURL_READY_AT="3", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.calls("curl")), 3)
        self.assertEqual(len(self.calls("sleep")), 2)
        self.assertIn("已启动", result.stdout)

    def test_logs_failure_is_nonzero(self):
        result = self.run_script("logs", MOCK_FAIL_LOGS="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls("docker", "logs")[0]["args"], ["logs", "-f", "mrright-server"])

    def test_invalid_command_or_option_has_no_side_effects(self):
        for args in (("unknown",), ("up", "--unknown")):
            with self.subTest(args=args):
                self.clear_calls()
                before = self.snapshot()
                result = self.run_script(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(before, self.snapshot())
                self.assertFalse(self.calls("docker"))

    # ── 链路自检: 网络属性对了不等于 runner→egress→server 通 ──────────────
    # 真实事故: 手工 docker run 重建控制面漏了 --alias server, 控制面 healthy、
    # 控制台可用, 但 runner claim connection reset、每个意图 0.2 秒失败。
    def test_up_passes_when_service_aliases_match_compose(self):
        result = self.run_script("up", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("链路自检通过", result.stdout)
        self.assertIn("已启动", result.stdout)

    def test_missing_server_alias_fails_before_reporting_started(self):
        containers = dict(stack_containers(server_aliases=()), abc123=runner_fixture())
        result = self.run_script("up", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS,
                                 MOCK_CONTAINERS=json.dumps(containers))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("缺少别名 server", result.stderr)
        self.assertNotIn("已启动", result.stdout + result.stderr)
        # up 本身会建 data/logs 与构建镜像; 这里要证明的是自检不动网络/容器。
        self.assert_safe_calls()
        self.assertFalse(self.calls("docker", "stop"))
        for event in self.calls("docker", "network"):
            self.assertIn(event["args"][1], ("ls", "inspect"))

    def test_missing_egress_alias_fails(self):
        containers = dict(stack_containers(egress_aliases=()), abc123=runner_fixture())
        result = self.run_script("up", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS,
                                 MOCK_CONTAINERS=json.dumps(containers))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("缺少别名 egress", result.stderr)
        self.assertNotIn("已启动", result.stdout + result.stderr)

    def test_stopped_control_plane_fails_link_check(self):
        containers = dict(stack_containers(server_running=False), abc123=runner_fixture())
        result = self.run_script("up", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS,
                                 MOCK_CONTAINERS=json.dumps(containers))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("未在运行", result.stderr)
        self.assertNotIn("已启动", result.stdout + result.stderr)

    def test_link_check_inspect_failure_fails_closed(self):
        result = self.run_script("up", MRRIGHT_INTERNAL_TOKEN=INTERNAL, MRRIGHT_EGRESS_TOKEN=EGRESS,
                                 MOCK_FAIL_CONTAINER_INSPECT="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("已启动", result.stdout + result.stderr)
        self.assertNotIn("链路自检通过", result.stdout)

    def test_link_check_is_readonly_and_skipped_by_other_commands(self):
        for command in ("build", "logs", "down"):
            with self.subTest(command=command):
                self.clear_calls()
                self.assert_readonly((command,))
                self.assertNotIn("链路自检", self.run_script(command).stdout)


if __name__ == "__main__":
    unittest.main()
