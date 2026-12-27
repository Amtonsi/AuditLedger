"""Целевые регрессионные тесты штатной среды Compose для рабочего развёртывания.

Эти тесты намеренно используют только стандартную библиотеку, чтобы проверять
контракт контейнера на узлах без Docker или прежнего Python-приложения.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]


def service(compose: str, name: str) -> str:
    match = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  \w|^volumes:)", compose)
    if match is None:
        raise AssertionError(f"Missing Compose service: {name}")
    return match.group(1)


class NativeComposeRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
        cls.dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    def test_python_development_commands_select_the_worker(self) -> None:
        # The server embeds release agents that are absent from a fresh checkout.
        for path in (
            "README.md",
            "docs/deployment.md",
            "docs/manuals/administrator.md",
            "docs/manuals/developer.md",
            "docs/manuals/edition/03-installation.md",
            "docs/testing.md",
            "docs/rule-format.md",
        ):
            with self.subTest(path=path):
                text = (ROOT / path).read_text(encoding="utf-8")
                commands = re.findall(r"(?:^|`)(cargo (?:build|test) --locked[^`\n]*)", text, re.M)
                self.assertFalse(set(commands) & {"cargo build --locked", "cargo test --locked"})
                self.assertTrue(any("-p audit-worker" in cmd for cmd in commands))

    def test_compose_guides_prepare_agents_before_build_and_use_native_cli(self) -> None:
        binaries = re.findall(r"^COPY ((?:linux|windows)-agent/target/\S+) ", self.dockerfile, re.M)
        self.assertEqual(len(binaries), 2)
        for path in ("docs/deployment.md", "docs/manuals/edition/03-installation.md"):
            with self.subTest(path=path):
                text = (ROOT / path).read_text(encoding="utf-8")
                before, command, after = text.partition("docker compose up -d --build")
                self.assertTrue(command)
                with self.subTest(step="inputs"):
                    self.assertFalse([binary for binary in binaries if binary not in before])
                with self.subTest(step="commands"):
                    self.assertEqual(
                        re.findall(r"^docker compose exec api (\S+) (\S+)", after, re.M),
                        [("/usr/local/bin/auditledger-server", op) for op in ("user-add", "project-add")],
                    )

    def test_standalone_agent_guide_links_to_published_documentation(self) -> None:
        # The release contains a copy of this file outside the repository tree.
        guide = (ROOT / "installer/agents/README.md").read_text(encoding="utf-8")
        target = re.search(r"\]\(([^)]+/linux-agent-status\.ru\.md)\)", guide)
        self.assertIsNotNone(target)
        self.assertRegex(target[1], r"^https://github\.com/Amtonsi/AuditLedger/blob/[^/]+/docs/")
        self.assertTrue((ROOT / "docs/linux-agent-status.ru.md").is_file())

    def test_native_command_matrix_and_dependencies(self) -> None:
        migrate = service(self.compose, "migrate")
        api = service(self.compose, "api")
        scheduler = service(self.compose, "scheduler")
        worker = service(self.compose, "worker")

        self.assertIn('entrypoint: ["/usr/local/bin/auditledger-server"]', self.compose)
        self.assertIn("command: [migrate, --provision-runtime]", migrate)
        self.assertIn('restart: "no"', migrate)
        self.assertIn("condition: service_healthy", migrate)
        self.assertIn('entrypoint: ["/usr/local/bin/audit-api-entrypoint"]', api)
        self.assertIn("condition: service_completed_successfully", api)
        self.assertIn("command: [schedule]", scheduler)
        self.assertIn("condition: service_completed_successfully", scheduler)
        self.assertIn("command: [serve]", worker)
        self.assertIn("network_mode: service:api", worker)
        self.assertIn("condition: service_healthy", worker)

    def test_api_and_scheduler_have_no_python_runtime(self) -> None:
        runtime = "\n".join(
            service(self.compose, name) for name in ("migrate", "api", "scheduler", "worker")
        )
        for forbidden in ("python", "uvicorn", "auditledger.app", "/opt/audit-env", "scheduler]"):
            self.assertNotIn(forbidden, runtime)

    def test_dsn_tokens_tls_and_snapshot_environment_are_preserved(self) -> None:
        migrate = service(self.compose, "migrate")
        api = service(self.compose, "api")
        scheduler = service(self.compose, "scheduler")
        worker = service(self.compose, "worker")

        self.assertIn(
            "postgresql://audit:${AUDIT_DB_PASSWORD:?set AUDIT_DB_PASSWORD}@db:5432/audit",
            migrate,
        )
        self.assertIn("AUDIT_DB_APP_PASSWORD: ${AUDIT_DB_APP_PASSWORD:?set AUDIT_DB_APP_PASSWORD}", migrate)
        self.assertIn(
            "postgresql://audit_runtime:${AUDIT_DB_APP_PASSWORD:?set AUDIT_DB_APP_PASSWORD}@db:5432/audit",
            api,
        )
        self.assertIn("AUDIT_WORKER_TOKEN: ${AUDIT_WORKER_TOKEN:?set AUDIT_WORKER_TOKEN}", api)
        self.assertIn("AUDIT_WORKER_TOKEN: ${AUDIT_WORKER_TOKEN:?set AUDIT_WORKER_TOKEN}", worker)
        self.assertIn("AUDIT_HTTP_ADDR: 127.0.0.1:8081", worker)
        for name, block in (("api", api), ("scheduler", scheduler)):
            with self.subTest(service=name):
                self.assertIn("<<: *runtime-environment", block)
        for variable in (
            "AUDIT_TLS_CERT_FILE",
            "AUDIT_TLS_KEY_FILE",
            "AUDIT_AGENT_HTTPS_ADDR",
            "AUDIT_AGENT_FALLBACK_PORT",
            "AUDIT_MANAGED_TLS_DIR",
            "AUDIT_INVENTORY_ENCRYPTION_KEY_FILE",
            "AUDIT_INVENTORY_ENCRYPTION_REQUIRED",
        ):
            self.assertRegex(self.compose, rf"(?m)^  {variable}:$")

    def test_healthcheck_port_volume_and_security_contract(self) -> None:
        api = service(self.compose, "api")
        database = service(self.compose, "db")
        self.assertIn('"127.0.0.1:${AUDIT_WEB_PORT:-8080}:8080"', api)
        self.assertIn("http://127.0.0.1:8080/readyz", api)
        self.assertNotIn("python", api)
        self.assertIn("test: [CMD, pg_isready, -U, audit, -d, audit]", database)
        self.assertIn("- db-data:/var/lib/postgresql/data", database)
        self.assertIn("db-data:", self.compose)
        self.assertEqual(self.compose.count("no-new-privileges:true"), 2)
        self.assertEqual(self.compose.count("cap_drop: [ALL]"), 2)

    def test_docker_final_stages_are_native_and_build_embeds_resources(self) -> None:
        self.assertIn("cargo build --release --locked -p auditledger-server -p audit-worker", self.dockerfile)
        for source in (
            "COPY server server",
            "COPY migrations migrations",
            "COPY checks checks",
            "COPY contracts contracts",
            "COPY auditledger auditledger",
            "COPY windows-agent/target/release/auditledger-agent.exe windows-agent/target/release/auditledger-agent.exe",
        ):
            self.assertIn(source, self.dockerfile)
        self.assertIn(
            "COPY --from=rust-build /src/target/release/auditledger-server /usr/local/bin/auditledger-server",
            self.dockerfile,
        )
        self.assertIn(
            "COPY --from=rust-build /src/target/release/audit-worker /usr/local/bin/audit-worker",
            self.dockerfile,
        )
        self.assertIn('ENTRYPOINT ["auditledger-server"]', self.dockerfile)
        self.assertIn('ENTRYPOINT ["audit-worker"]', self.dockerfile)

        final_stages = re.split(r"(?m)^FROM ", self.dockerfile)[1:]
        final_runtime = "\n".join(
            stage for stage in final_stages if stage.startswith(("debian:", "debian@"))
        )
        for forbidden in ("python:", "/bin/uv", "uv sync", "pyproject.toml", "/opt/audit-env"):
            self.assertNotIn(forbidden, final_runtime)
        self.assertIn("socat", final_runtime)
        self.assertIn("curl", final_runtime)

    def test_windows_and_linux_native_payloads_reach_rust_build_without_python(self) -> None:
        build_match = re.search(
            r"(?ms)\AFROM rust:[^\n]+ AS rust-build\n(.*?)(?=^FROM )",
            self.dockerfile,
        )
        self.assertIsNotNone(build_match, "Missing Rust build stage")
        rust_build = build_match.group(1)
        dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        for payload in (
            "windows-agent/target/release/auditledger-agent.exe",
            "linux-agent/target/x86_64-unknown-linux-gnu/release/auditledger-linux-agent",
        ):
            with self.subTest(payload=payload):
                self.assertIn(f"COPY {payload} {payload}", rust_build)
                self.assertIn(f"!{payload}", dockerignore)

        final_runtime = "\n".join(
            stage for stage in re.split(r"(?m)^FROM ", self.dockerfile)[1:]
            if stage.startswith(("debian:", "debian@"))
        ).lower()
        for forbidden in ("python", "uvicorn", "/opt/audit-env", "/bin/uv", "uv sync"):
            self.assertNotIn(forbidden, final_runtime)
        self.assertNotIn("copy windows-agent/", final_runtime)
        self.assertNotIn("copy linux-agent/", final_runtime)

    def test_loopback_relay_preserves_the_published_api_port(self) -> None:
        script_path = ROOT / "scripts" / "compose" / "api-entrypoint.sh"
        self.assertTrue(script_path.is_file(), "Missing native API entrypoint script")
        script = script_path.read_text(encoding="utf-8")
        self.assertIn("socat TCP-LISTEN:8080,fork,reuseaddr TCP:127.0.0.1:8082", script)
        self.assertIn("exec auditledger-server serve 127.0.0.1:8082", script)
        self.assertNotIn("python", script)
        self.assertIn(
            "!windows-agent/target/release/auditledger-agent.exe",
            (ROOT / ".dockerignore").read_text(encoding="utf-8"),
        )

    def test_shared_network_has_distinct_worker_and_api_loopback_endpoints(self) -> None:
        worker = service(self.compose, "worker")
        script = (ROOT / "scripts" / "compose" / "api-entrypoint.sh").read_text(encoding="utf-8")
        worker_match = re.search(
            r"(?m)^\s+AUDIT_HTTP_ADDR:\s*(?P<endpoint>127\.0\.0\.1:\d+)\s*$",
            worker,
        )
        relay_match = re.search(
            r"socat\s+TCP-LISTEN:(?P<published>\d+),fork,reuseaddr\s+"
            r"TCP:(?P<target>127\.0\.0\.1:\d+)",
            script,
        )
        api_match = re.search(
            r"exec\s+auditledger-server\s+serve\s+(?P<endpoint>127\.0\.0\.1:\d+)",
            script,
        )
        self.assertIsNotNone(worker_match, "Worker loopback endpoint is not configured")
        self.assertIsNotNone(relay_match, "Published-port relay is not configured")
        self.assertIsNotNone(api_match, "Rust API loopback endpoint is not configured")

        worker_endpoint = worker_match.group("endpoint")
        api_endpoint = api_match.group("endpoint")
        self.assertEqual(worker_endpoint, "127.0.0.1:8081")
        self.assertEqual(api_endpoint, "127.0.0.1:8082")
        self.assertNotEqual(api_endpoint, worker_endpoint)
        self.assertEqual(relay_match.group("published"), "8080")
        self.assertEqual(relay_match.group("target"), api_endpoint)

        api = service(self.compose, "api")
        self.assertIn('"127.0.0.1:${AUDIT_WEB_PORT:-8080}:8080"', api)
        self.assertIn("http://127.0.0.1:8080/readyz", api)


    def test_worker_loopback_endpoint_has_listener_or_relay(self) -> None:
        worker = service(self.compose, "worker")
        script = (ROOT / "scripts" / "compose" / "api-entrypoint.sh").read_text(encoding="utf-8")
        worker_match = re.search(
            r"(?m)^\s+AUDIT_HTTP_ADDR:\s*(?P<endpoint>127\.0\.0\.1:\d+)\s*$",
            worker,
        )
        api_match = re.search(
            r"exec\s+auditledger-server\s+serve\s+(?P<endpoint>127\.0\.0\.1:\d+)",
            script,
        )
        self.assertIsNotNone(worker_match, "Worker loopback endpoint is not configured")
        self.assertIsNotNone(api_match, "Rust API loopback endpoint is not configured")
        worker_port = worker_match.group("endpoint").rsplit(":", 1)[1]
        api_endpoint = api_match.group("endpoint")
        self.assertIn(
            f"socat TCP-LISTEN:{worker_port},fork,reuseaddr TCP:{api_endpoint}",
            script,
            "Worker endpoint must have a listener or relay to the Rust API",
        )


if __name__ == "__main__":
    unittest.main()
