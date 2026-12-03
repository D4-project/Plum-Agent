"""Regression test for configuration-only startup."""

import json
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from utils import netutils, setup


class SetupModeTest(unittest.TestCase):
    """Regression checks for setup mode test."""

    def test_pqc_openssl_version_boundary(self):
        """Check the scanner CLI version, including alternative TLS implementations."""
        for banner, compatible in (
            (b"OpenSSL 1.1.1w 11 Sep 2023", False),
            (b"OpenSSL 3.4.9", False),
            (b"LibreSSL 4.0.0", False),
            (b"OpenSSL 3.5.0-alpha1", False),
            (b"OpenSSL 3.5.0 8 Apr 2025", True),
            (b"OpenSSL 3.10.0", True),
            (b"OpenSSL 4.0.0", True),
        ):
            with (
                self.subTest(banner=banner),
                patch.object(setup.logger, "warning") as warn,
            ):
                setup._check_pqc_openssl({"version": banner.decode("ascii")})
                self.assertEqual(warn.call_count, 0 if compatible else 1)

    def test_masscan_ip_warns_for_kernel_address(self):
        """IPv4/IPv6 kernel addresses are accepted with a single warning."""
        for address in ("192.0.2.10", "2001:db8::10"):
            with (
                self.subTest(address=address),
                patch.object(setup.subprocess, "run") as run,
            ):
                run.return_value.stdout = json.dumps(
                    [{"addr_info": [{"local": address}, {"local": address}]}]
                )
                with self.assertLogs("Plum_Agent", level="WARNING") as logs:
                    self.assertEqual(setup.validate_masscan_ip(address), address)
                self.assertEqual(len(logs.records), 1)
                self.assertEqual(logs.records[0].levelname, "WARNING")
                self.assertIn("kernel interface; continuing", logs.output[0])

    def test_masscan_ip_still_validates_unicast_addresses_and_family(self):
        """A warning for kernel assignment does not bypass address validation."""
        with patch.object(setup.subprocess, "run") as run:
            run.return_value.stdout = '[{"addr_info":[{"local":"192.0.2.10"}]}]'
            with self.assertNoLogs("Plum_Agent", level="WARNING"):
                self.assertEqual(setup.validate_masscan_ip("192.0.2.11"), "192.0.2.11")
        for address in ("garbage", "127.0.0.1", "224.0.0.1", "0.0.0.0"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                setup.validate_masscan_ip(address)
        with self.assertRaises(ValueError):
            setup.validate_masscan_ip("2001:db8::10", version=4)

    def test_setup_accepts_assigned_masscan_ip_from_cli_or_yaml(self):
        """Legacy/family CLI options and YAML no longer stop setup on local IPs."""
        for source, key, address in (
            ("cli", "masscan_ip", "192.0.2.10"),
            ("cli", "masscan_ip_v4", "192.0.2.10"),
            ("cli", "masscan_ip_v6", "2001:db8::10"),
            ("yaml", "masscan_ip_v4", "192.0.2.10"),
            ("yaml", "masscan_ip_v6", "2001:db8::10"),
        ):
            args = Namespace(setup=True)
            config = {
                "uid": "test-agent",
                "ext_ip": "192.0.2.1",
                "island": "https://example.invalid",
                "agent_key": "test-only",
                "nmap_disabled": True,
                "masscan_disabled": True,
            }
            if source == "cli":
                setattr(args, key, address)
            else:
                config[key] = address
            with (
                self.subTest(source=source, key=key),
                patch.object(setup.subprocess, "run") as run,
                patch.object(setup, "save_config") as save,
                patch.object(setup, "robust_request") as request,
                self.assertLogs("Plum_Agent", level="WARNING"),
            ):
                run.return_value.stdout = json.dumps(
                    [{"addr_info": [{"local": address}]}]
                )
                result = setup.setup(config, args)
                expected_key = "masscan_ip_v4" if key == "masscan_ip" else key
                self.assertEqual(result[expected_key], address)
                if source == "cli":
                    save.assert_called()
                request.assert_not_called()

    def test_invalid_disabled_flags_stop_before_discovery_or_registration(self):
        """Verify invalid disabled flags stop before discovery or registration."""
        args = Namespace(setup=False, island=None, agentkey=None, ipext=None)
        for value in ("false", 0, None):
            with (
                self.subTest(value=value),
                patch.object(setup, "locate_elf") as locate,
                patch.object(setup, "get_ext_ip") as external_ip,
                patch.object(setup, "robust_request") as request,
            ):
                with (
                    self.assertLogs("Plum_Agent", level="ERROR") as logs,
                    self.assertRaises(SystemExit) as error,
                ):
                    setup.setup(
                        {"nmap_disabled": value, "masscan_disabled": True}, args
                    )
                self.assertEqual(error.exception.code, 1)
                self.assertIn("nmap_disabled", logs.output[0])
                locate.assert_not_called()
                external_ip.assert_not_called()
                request.assert_not_called()

    def test_masscan_only_agent_registers_capability(self):
        """Verify masscan only agent registers capability."""
        args = Namespace(
            setup=False,
            island=None,
            agentkey=None,
            ipext=None,
            scanparallel=None,
            logrotation=None,
            scanhours=None,
        )
        config = {
            "uid": "test-agent",
            "ext_ip": "192.0.2.1",
            "island": "https://example.invalid",
            "agent_key": "test-only",
            "nmap_disabled": True,
        }
        with (
            patch.object(setup, "locate_elf", return_value=(True, "/usr/bin/masscan")),
            patch.object(setup, "_masscan_has_raw_socket_access", return_value=True),
            patch.object(setup, "_masscan_supports_ipv6", return_value=False),
            patch.object(setup, "get_ext_ips", return_value={4: "192.0.2.1"}),
            patch.object(
                setup,
                "robust_request",
                side_effect=({"tool_inventory": True}, {"message": "ready"}),
            ) as request,
        ):
            result = setup.setup(config, args)
        self.assertEqual(result["capabilities"], ["masscan"])
        self.assertEqual(request.call_args.kwargs["data"]["capabilities"], ["masscan"])
        self.assertEqual(request.call_args.kwargs["data"]["masscan_families"], ["ipv4"])
        self.assertNotIn("capabilities", result["botinfo"])
        self.assertNotIn("tool_versions", request.call_args.kwargs["data"])

    def test_tool_versions_use_startup_beacon_and_preserve_executable_aliases(self):
        """Send the actual launcher paths and version banners once to Island."""
        config = {
            "uid": "test-agent",
            "ext_ip": "192.0.2.1",
            "island": "https://example.invalid",
            "agent_key": "test-only",
        }
        with tempfile.TemporaryDirectory() as directory:
            nmap = Path(directory) / "nmap"
            nmap.symlink_to("/usr/bin/snap")
            paths = [str(nmap), "/usr/bin/masscan", "/usr/bin/openssl"]
            with (
                patch.object(
                    setup, "locate_elf", side_effect=[(True, path) for path in paths]
                ),
                patch.object(
                    setup, "_masscan_has_raw_socket_access", return_value=True
                ),
                patch.object(setup, "_masscan_supports_ipv6", return_value=False),
                patch.object(setup, "get_ext_ips", return_value={4: "192.0.2.1"}),
                patch.object(
                    setup,
                    "robust_request",
                    side_effect=(
                        {"tool_inventory": True, "tool_versions": True},
                        {"message": "ready"},
                    ),
                ) as request,
                patch.object(
                    setup.subprocess,
                    "check_output",
                    side_effect=(
                        b"OpenSSL 3.5.5 (Library: OpenSSL 3.5.5)\n",
                        b"Nmap version 7.98\nCompiled with: ...",
                        setup.subprocess.CalledProcessError(
                            1,
                            [paths[1], "--version"],
                            output=b"\nMasscan version 1.3.2\n",
                        ),
                    ),
                ) as probe,
            ):
                result = setup.setup(config, Namespace(setup=False))
        expected = {
            tool: {"path": path, "version": banner}
            for tool, path, banner in zip(
                ("nmap", "masscan", "openssl"),
                paths,
                (
                    "Nmap version 7.98",
                    "Masscan version 1.3.2",
                    "OpenSSL 3.5.5 (Library: OpenSSL 3.5.5)",
                ),
            )
        }
        self.assertEqual(result["nmap_path"], str(nmap))
        self.assertEqual(request.call_args.kwargs["data"]["tool_versions"], expected)
        self.assertNotIn("tool_versions", result["botinfo"])
        self.assertEqual(
            [entry.args[0] for entry in probe.call_args_list],
            [[paths[2], "version"], [paths[0], "--version"], [paths[1], "--version"]],
        )

    def test_unavailable_versions_keep_paths(self):
        """Missing tools and timeouts do not stop the agent from reporting."""
        with patch.object(
            setup.subprocess,
            "check_output",
            side_effect=setup.subprocess.TimeoutExpired("masscan", 5),
        ) as probe:
            self.assertEqual(
                setup._startup_tool_versions({"masscan_path": "/bin/masscan"}, None),
                {"masscan": {"path": "/bin/masscan"}},
            )
            probe.assert_called_once()

    def test_legacy_island_registers_nmap_without_inventory_or_masscan_checks(self):
        """Verify legacy island registers nmap without inventory or masscan checks."""
        args = Namespace(setup=False)
        for missing_status in (404, 405):
            config = {
                "uid": "test-agent",
                "ext_ip": "192.0.2.1",
                "island": "https://example.invalid",
                "agent_key": "test-only",
                "masscan_path": "/previous/masscan",
            }
            with (
                self.subTest(status=missing_status),
                patch.object(netutils.requests, "get") as get,
                patch.object(netutils.requests, "post") as post,
                patch.object(netutils.time, "sleep") as sleep,
                patch.object(
                    setup,
                    "locate_elf",
                    side_effect=((True, "/test/nmap"), (False, None)),
                ) as locate,
                patch.object(setup, "_masscan_has_raw_socket_access") as raw_access,
            ):
                get.return_value.status_code = missing_status
                post.return_value.status_code = 200
                post.return_value.json.return_value = {"message": "ready"}
                result = setup.setup(config, args)
                get.assert_called_once()
                post.assert_called_once()
                sleep.assert_not_called()
                self.assertEqual(locate.call_args_list, [call("nmap"), call("openssl")])
                raw_access.assert_not_called()
                self.assertEqual(result["capabilities"], ["nmap"])
                self.assertNotIn("masscan_path", result)
                payload = json.loads(post.call_args.kwargs["json"])
                self.assertNotIn("capabilities", payload)
                self.assertNotIn("tool_versions", payload)
                self.assertEqual(payload["UID"], "test-agent")
                self.assertEqual(payload["AGENT_KEY"], "test-only")

    def test_legacy_island_does_not_override_disabled_nmap(self):
        """Verify legacy island does not override disabled nmap."""
        config = {
            "uid": "test-agent",
            "ext_ip": "192.0.2.1",
            "island": "https://example.invalid",
            "agent_key": "test-only",
            "nmap_disabled": True,
        }
        with (
            patch.object(
                setup, "robust_request", side_effect=netutils.EndpointUnavailable
            ) as request,
            patch.object(setup, "locate_elf") as locate,
            self.assertLogs("Plum_Agent", level="ERROR") as logs,
            self.assertRaises(SystemExit) as error,
        ):
            setup.setup(config, Namespace(setup=False))
        self.assertEqual(error.exception.code, 1)
        self.assertIn("Legacy Island requires Nmap", logs.output[0])
        request.assert_called_once()
        locate.assert_not_called()

    def test_protocol_failure_does_not_send_legacy_beacon(self):
        """Verify protocol failure does not send legacy beacon."""
        config = {"island": "https://example.invalid", "agent_key": "test-only"}
        with (
            patch.object(netutils.requests, "get") as get,
            patch.object(netutils.requests, "post") as post,
            patch.object(netutils.time, "sleep"),
            self.assertRaises(SystemExit) as error,
        ):
            get.return_value.status_code = 403
            setup.setup(config, Namespace(setup=False))
        self.assertEqual(error.exception.code, 5)
        post.assert_not_called()

    def test_debug_logs_omit_agent_key(self):
        """Verify debug logs omit agent key."""
        secret = "synthetic-credential-for-logs-test"
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(netutils.requests, "post") as post,
            self.assertLogs("Plum_Agent", level="DEBUG") as logs,
        ):
            (Path(temp) / "config").mkdir()
            setup.save_config({"THIS_DIR": temp, "agent_key": secret})
            post.return_value.status_code = 200
            post.return_value.text = secret
            post.return_value.json.return_value = {"message": "ready"}
            reply = netutils.robust_request(
                "https://example.invalid", method="POST", data={"AGENT_KEY": secret}
            )
            self.assertEqual(reply, {"message": "ready"})
        self.assertNotIn(secret, "\n".join(logs.output))

    def test_setup_only_skips_disabled_binary(self):
        """Verify setup only skips disabled binary."""
        args = Namespace(setup=True, island=None, agentkey=None, ipext=None)
        config = {
            "uid": "test-agent",
            "ext_ip": "192.0.2.1",
            "island": "https://example.invalid",
            "agent_key": "test-only",
            "nmap_disabled": True,
            "masscan_disabled": True,
            "nmap_path": "/previous/nmap",
        }
        with (
            patch.object(setup, "locate_elf") as locate,
            patch.object(setup, "_check_pqc_openssl") as check_openssl,
            patch.object(setup, "robust_request") as request,
        ):
            self.assertIs(setup.setup(config, args), config)
        locate.assert_not_called()
        check_openssl.assert_not_called()
        request.assert_not_called()
        self.assertNotIn("nmap_path", config)

    def test_returns_config_without_registering(self):
        """Verify returns config without registering."""
        args = Namespace(setup=True, island=None, agentkey=None, ipext=None)
        config = {
            "uid": "test-agent",
            "ext_ip": "192.0.2.1",
            "island": "https://example.invalid",
            "agent_key": "test-only",
            "logrotation": "7",
        }
        with (
            patch.object(
                setup,
                "locate_elf",
                side_effect=((True, "/test/nmap"), (False, None), (False, None)),
            ),
            patch.object(setup, "robust_request") as register,
            self.assertLogs("Plum_Agent", level="WARNING") as logs,
        ):
            result = setup.setup(config, args)
        self.assertEqual(len(logs.records), 1)
        self.assertIn("OpenSSL CLI 3.5.0 or later", logs.output[0])
        self.assertIn("openssl was not found on PATH", logs.output[0])
        self.assertEqual(result["capabilities"], ["nmap"])
        register.assert_not_called()
        self.assertIs(result, config)
        self.assertEqual(result["logrotation"], 7)
