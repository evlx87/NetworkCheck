import ast
import inspect
import io
import json
import logging
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from ncheck import admin_cli, cli, config, db, discovery, enrichment, scanner, settings, state
from ncheck import logging_config
from ncheck import reports as reports_mod
from ncheck import timeutil
from ncheck.server import store
from ncheck.config import STATUS_CONFLICT, STATUS_OFFLINE, STATUS_OCCUPIED


EMPTY_PROFILE = {
    "hostname": "",
    "friendly_name": "",
    "manufacturer": "",
    "device_type": "",
    "model": "",
    "os": "",
    "confidence": None,
}


def fake_enrich_devices(ips, **kwargs):
    """Патч для scanner.enrich_devices: пустой профиль на каждый IP."""
    return {ip: dict(EMPTY_PROFILE) for ip in ips}


def make_device(ip, status=STATUS_OCCUPIED, **overrides):
    device = {
        "ip": ip,
        "status": status,
        "macs": ["AA:BB:CC:DD:EE:01"],
        "manufacturer": "",
        "device_type": "",
        "model": "",
        "os": "",
        "hostname": "",
        "friendly_name": "",
        "confidence": None,
        "open_ports": [],
        "banners": {},
        "snmp": {},
        "smb": None,
        "conflict": status == STATUS_CONFLICT,
        "online": status != STATUS_OFFLINE,
        "passive_only": False,
        "last_seen": "2026-12-18T11:00:00",
    }
    device.update(overrides)
    return device


def make_snapshot(devices, timestamp="2026-12-18T12:00:00",
                  subnet="192.168.0.0/24", total_hosts=254):
    online = [d for d in devices
              if d["status"] in (STATUS_OCCUPIED, STATUS_CONFLICT)]
    offline = [d for d in devices if d["status"] == STATUS_OFFLINE]
    return {
        "timestamp": timestamp,
        "subnet": subnet,
        "devices": devices,
        "online_count": len(online),
        "offline_count": len(offline),
        "passive_count": 0,
        "total_hosts": total_hosts,
    }


class SettingsTests(unittest.TestCase):
    def test_explicit_missing_config_does_not_fall_back_to_project_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "missing.toml")
            with self.assertRaises(FileNotFoundError):
                settings.find_config_file(missing)


class LazySettingsTests(unittest.TestCase):
    """Подэтап 1.1: конфигурация не должна иметь сайд-эффектов на импорте."""

    def test_importing_config_does_not_load_config_or_openpyxl(self):
        code = (
            "import sys; import ncheck.config, ncheck.settings; "
            "assert ncheck.settings._CONFIG is None, 'конфиг прочитан на импорте'; "
            "assert 'openpyxl' not in sys.modules, 'openpyxl импортирован'; "
            "assert ncheck.config.DEFAULT_SUBNET"
        )
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, "-c", code],
                cwd=tmp, capture_output=True, text=True,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_reset_settings_picks_up_new_config_file(self):
        original = os.environ.get("NCHECK_CONFIG")
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.toml"
            cfg.write_text('[scan]\nsubnet = "10.9.8.0/24"\n', encoding="utf-8")
            try:
                os.environ["NCHECK_CONFIG"] = str(cfg)
                settings.reset_settings()
                self.assertEqual(
                    settings.get("scan.subnet"), "10.9.8.0/24"
                )
                # Фасад config.py читает то же значение лениво.
                self.assertEqual(config.DEFAULT_SUBNET, "10.9.8.0/24")
            finally:
                if original is None:
                    os.environ.pop("NCHECK_CONFIG", None)
                else:
                    os.environ["NCHECK_CONFIG"] = original
                settings.reset_settings()

    def test_lazy_defaults_are_resolved_at_call_time(self):
        original = os.environ.get("NCHECK_CHUNK_SIZE")
        try:
            os.environ["NCHECK_CHUNK_SIZE"] = "7"
            settings.reset_settings()
            self.assertEqual(
                inspect.signature(discovery.arp_scan)
                .parameters["chunk_size"].default, None
            )
            self.assertEqual(settings.get("limits.chunk_size"), 7)
            self.assertEqual(config.CHUNK_SIZE, 7)
        finally:
            if original is None:
                os.environ.pop("NCHECK_CHUNK_SIZE", None)
            else:
                os.environ["NCHECK_CHUNK_SIZE"] = original
            settings.reset_settings()


class EnrichmentTests(unittest.TestCase):
    @unittest.skipUnless(enrichment.HAS_HOSTLENS, "hostlens не установлен")
    def test_hostlens_wrapper_uses_client_api_and_forwards_mode(self):
        self.assertTrue(hasattr(enrichment, "_HostLens"))
        calls = {}

        class FakeHostLens:
            async def identify(self, target, *, mode="normal"):
                calls["target"] = target
                calls["mode"] = mode
                return SimpleNamespace(hostname="host", confidence=0.8)

        with mock.patch.object(enrichment, "_HostLens", FakeHostLens):
            profile = enrichment._hl_identify("192.0.2.10", mode="deep")

        self.assertEqual(calls, {"target": "192.0.2.10", "mode": "deep"})
        self.assertEqual(profile.hostname, "host")

    def test_ssdp_location_with_file_scheme_is_not_opened(self):
        class FakeSocket:
            def settimeout(self, timeout):
                pass

            def sendto(self, data, address):
                pass

            def recvfrom(self, size):
                return (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Location: file:///etc/passwd\r\n"
                    b"ST: upnp:rootdevice\r\n\r\n",
                    ("192.168.0.10", 1900),
                )

            def close(self):
                pass

        with mock.patch.object(enrichment.socket, "socket",
                               return_value=FakeSocket()), \
                mock.patch("urllib.request.urlopen") as urlopen:
            result = enrichment.grab_ssdp("192.168.0.10", timeout=0.01)

        urlopen.assert_not_called()
        self.assertEqual(result["location"], "file:///etc/passwd")

    def test_reverse_dns_does_not_leak_global_socket_timeout(self):
        previous = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(None)
            with mock.patch.object(enrichment, "HAS_HOSTLENS", False), \
                    mock.patch.object(enrichment, "HAS_MAC_VENDOR", False), \
                    mock.patch.object(socket, "gethostbyaddr",
                                      side_effect=OSError("no PTR")):
                profile = enrichment.enrich_device("192.0.2.10", [])
            self.assertEqual(profile["hostname"], "")
            self.assertIsNone(socket.getdefaulttimeout())
        finally:
            socket.setdefaulttimeout(previous)


class StateTests(unittest.TestCase):
    def test_cleanup_handles_aware_and_naive_timestamps(self):
        now = datetime.now(timezone.utc)
        old_z = (now - timedelta(days=120)).isoformat().replace("+00:00", "Z")
        recent = (now - timedelta(days=1)).isoformat()
        future_tz = datetime.now().astimezone() + timedelta(days=1)
        known = {
            "192.168.0.1": {"last_seen": old_z},
            "192.168.0.2": {"last_seen": recent},
            "192.168.0.3": {"last_seen": future_tz.isoformat()},
            "192.168.0.4": {"last_seen": "not-a-date"},
        }

        with redirect_stdout(io.StringIO()):
            result = state.cleanup_known_devices(known, retention_days=90)

        self.assertIn("192.168.0.2", result)
        self.assertIn("192.168.0.2", result)
        self.assertIn("192.168.0.3", result)
        self.assertIn("192.168.0.4", result)

    def test_history_stats_collects_friendly_name_and_hostname(self):
        history = [{
            "timestamp": "2026-12-18T12:00:00",
            "devices": [{
                "ip": "192.168.0.10",
                "status": STATUS_CONFLICT,
                "hostname": "host-10",
                "friendly_name": "Бухгалтерия",
                "macs": ["AA:BB:CC:DD:EE:10"],
            }],
        }]

        stats = state.ip_history_stats("192.168.0.10", history)

        self.assertEqual(stats["hostnames_seen"], ["host-10", "Бухгалтерия"])
        self.assertEqual(stats["conflict_count"], 1)

    def test_save_snapshot_respects_zero_and_rejects_negative_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            history_file = os.path.join(tmp, "history.json")
            state.save_snapshot({"timestamp": "t1"}, history_file, max_entries=0)
            self.assertEqual(state.load_full_history(history_file), [])
            with self.assertRaises(ValueError):
                state.save_snapshot({"timestamp": "t2"}, history_file,
                                    max_entries=-1)

    def test_non_object_registry_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "known.json")
            Path(path).write_text(json.dumps(["not", "a", "registry"]),
                                  encoding="utf-8")
            with self.assertLogs("ncheck.state", level="WARNING") as captured:
                self.assertEqual(state.load_known_devices(path), {})
            self.assertIn("Не удалось прочитать реестр",
                          "\n".join(captured.output))


class ScannerTests(unittest.TestCase):
    def test_offline_registry_is_limited_to_scanned_subnet(self):
        known = {
            "192.168.0.50": {"macs": ["AA:BB:CC:DD:EE:50"],
                             "last_seen": "2026-12-17T10:00:00"},
            "10.0.0.7": {"macs": ["AA:BB:CC:DD:EE:07"],
                         "last_seen": "2026-12-17T10:00:00"},
            "not-an-ip": {"macs": [], "last_seen": "2026-12-17T10:00:00"},
        }
        with mock.patch.object(scanner, "arp_scan",
                               return_value={"192.168.0.10": ["AA:BB:CC:DD:EE:10"]}), \
                mock.patch.object(scanner, "enrich_devices",
                                  side_effect=fake_enrich_devices), \
                mock.patch.object(scanner, "is_wsl", return_value=False):
            with self.assertLogs("ncheck.scanner", level="INFO") as captured:
                snapshot, _ = scanner.build_snapshot(
                    "192.168.0.0/24", known, enable_ports=False
                )

        self.assertIn("Фаза 1/4: ARP-сканирование", "\n".join(captured.output))
        offline = [d["ip"] for d in snapshot["devices"]
                   if d["status"] == STATUS_OFFLINE]
        self.assertEqual(offline, ["192.168.0.50"])
        self.assertEqual(snapshot["online_count"], 1)
        self.assertEqual(snapshot["offline_count"], 1)
        self.assertEqual(snapshot["total_hosts"] - snapshot["online_count"]
                         - snapshot["offline_count"], 252)


class ReportTests(unittest.TestCase):
    def test_pie_legend_escapes_labels(self):
        markup = reports_mod._svg_pie_chart(
            {'<img src=x onerror="alert(1)">': 1}
        )
        self.assertIn("&lt;img src=x", markup)
        self.assertIn("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;", markup)

    def test_dashboard_escapes_network_data_and_json(self):
        host = "</script><script>alert(1)</script>\u2028line"
        dtype = '<img src=x onerror="alert(2)">'
        vendor = '<svg onload="alert(3)">'
        snapshot = make_snapshot([make_device(
            "192.168.0.10", hostname=host, device_type=dtype,
            manufacturer=vendor,
        )])
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "dashboard.html"
            reports_mod.write_html_dashboard(snapshot, [], str(output))
            text = output.read_text(encoding="utf-8")

        self.assertNotIn("</script><script>alert(1)", text)
        self.assertNotIn("<img src=x onerror=", text)
        self.assertNotIn("<svg onload=", text)
        self.assertIn("\\u003c/script\\u003e", text)
        self.assertNotIn("\u2028", text)
        self.assertIn("\\u2028", text)
        # Данные живут только во встроенном JSON: < экранируется в \u003c.
        self.assertIn("\\u003cimg src=x onerror=", text)

    def test_dashboard_embeds_changes_as_events(self):
        previous = make_snapshot([
            make_device("192.168.0.10", hostname="old-host"),
        ], timestamp="2026-12-18T11:00:00")
        current = make_snapshot([
            make_device("192.168.0.10", hostname="old-host"),
            make_device("192.168.0.20", hostname="new-host"),
        ], timestamp="2026-12-18T12:00:00")
        history = [previous]
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "dashboard.html"
            reports_mod.write_html_dashboard(current, history, str(output))
            text = output.read_text(encoding="utf-8")

        self.assertEqual(history, [previous])
        # Статический снимок (этап 3.2): изменения между снимками переносятся
        # во вкладку «События/алерты» встроенным payload'ом.
        self.assertIn('"event_type": "DEVICE_NEW"', text)
        self.assertIn('"ip": "192.168.0.20"', text)
        self.assertIn("Новое устройство", text)
        self.assertIn('"total": 1', text)


class CliTests(unittest.TestCase):
    def test_version_flag_prints_package_version(self):
        from ncheck import __version__

        parser = cli._build_parser()
        # Имя программы фиксировано, чтобы `python -m ncheck --version`
        # печатал `ncheck 2.1.0.dev1`, а не `__main__.py ...`.
        self.assertEqual(parser.prog, "ncheck")
        with redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit) as raised:
                parser.parse_args(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), f"ncheck {__version__}")

    @unittest.skipIf(os.name == "nt", "проверка ветки geteuid для POSIX")
    def test_non_root_syn_scan_is_switched_to_connect_scan(self):
        args = cli._build_parser().parse_args([
            "--enable-ports", "--nmap-args=-T4 -sS -Pn",
        ])
        with mock.patch.object(cli.os, "geteuid", return_value=1000), \
                mock.patch.object(discovery, "has_raw_capability",
                                  return_value=False):
            changed = cli._downgrade_syn_scan_for_non_root(args)
        self.assertTrue(changed)
        self.assertEqual(args.nmap_args, "-T4 -sT -Pn")

        root_args = cli._build_parser().parse_args(["--enable-ports"])
        with mock.patch.object(cli.os, "geteuid", return_value=0):
            self.assertFalse(cli._downgrade_syn_scan_for_non_root(root_args))
        self.assertIn("-sS", root_args.nmap_args)

    @unittest.skipIf(os.name == "nt", "проверка ветки geteuid для POSIX")
    def test_main_passes_connect_scan_args_to_snapshot(self):
        snapshot = make_snapshot([
            make_device("192.168.0.10", hostname="old-host"),
        ], timestamp="2026-12-18T12:00:00")
        captured = {}

        def fake_build_snapshot(subnet, known, **kwargs):
            captured.update({"subnet": subnet, **kwargs})
            return snapshot, list(snapshot["devices"])

        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                argv = [
                    "--known-file", os.path.join(tmp, "known.json"),
                    "--history-file", os.path.join(tmp, "history.json"),
                    "--output", os.path.join(tmp, "report.xlsx"),
                    "--html", os.path.join(tmp, "dashboard.html"),
                    "--json", os.path.join(tmp, "report.json"),
                    "--enable-ports", "--nmap-args=-T4 -sS",
                ]
                with mock.patch.object(cli.os, "geteuid", return_value=1000), \
                        mock.patch.object(discovery, "has_raw_capability",
                                          return_value=False), \
                        mock.patch.object(cli, "build_snapshot",
                                          side_effect=fake_build_snapshot), \
                        mock.patch.object(cli, "check_subnet_matches",
                                          return_value=[]), \
                        mock.patch.object(cli, "_install_signal_handler"), \
                        redirect_stdout(io.StringIO()), \
                        mock.patch("sys.stderr", new=io.StringIO()):
                    cli.main(argv)
                    logging_config.reset_logging()

                self.assertEqual(captured["nmap_args"], "-T4 -sT")
                self.assertTrue(Path(tmp, "report.xlsx").is_file())
                self.assertTrue(Path(tmp, "dashboard.html").is_file())
                self.assertTrue(Path(tmp, "report.json").is_file())
                # SQLite — единый источник истины: JSON не пишется.
                self.assertFalse(Path(tmp, "history.json").exists())
                self.assertFalse(Path(tmp, "known.json").exists())
                self.assertTrue(Path(tmp, "ncheck.db").is_file())
                # Реестр после скана читается из БД.
                known_from_db = db.load_known_devices_from_db(
                    os.path.join(tmp, "ncheck.db"))
                self.assertIn("192.168.0.10", known_from_db)
            finally:
                os.chdir(cwd)


class DatabaseTests(unittest.TestCase):
    def test_uid_tracks_changed_primary_mac(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "test.db")
            db.init_db(path)
            conn = db.get_connection(path)
            try:
                first_id = db.upsert_device(
                    conn, "192.168.0.10", ["aa:bb:cc:dd:ee:01"],
                    {"hostname": "old"}, timestamp="2026-12-18T10:00:00",
                )
                second_id = db.upsert_device(
                    conn, "192.168.0.10", ["aa:bb:cc:dd:ee:02"],
                    {"hostname": "new"}, timestamp="2026-12-18T11:00:00",
                )
                conn.commit()
                row = conn.execute(
                    "SELECT uid, primary_mac FROM devices WHERE id = ?",
                    (first_id,),
                ).fetchone()
                self.assertEqual(second_id, first_id)
                self.assertEqual(row["primary_mac"], "AA:BB:CC:DD:EE:02")
                self.assertEqual(row["uid"], "mac:AA:BB:CC:DD:EE:02")
            finally:
                conn.close()



class TimeTests(unittest.TestCase):
    """Подэтап 1.4: единое время UTC, совместимость со старыми naive-записями."""

    def test_now_iso_and_utc_now_are_aware_utc(self):
        value = timeutil.now_iso()
        parsed = datetime.fromisoformat(value)
        self.assertTrue(value.endswith("+00:00"))
        self.assertEqual(parsed.utcoffset(), timedelta(0))
        self.assertEqual(parsed.microsecond, 0)
        self.assertIs(timeutil.utc_now().tzinfo, timezone.utc)
        self.assertEqual(timeutil.utc_now().utcoffset(), timedelta(0))
        self.assertEqual(timeutil.utc_now().microsecond, 0)

    def test_iso_utc_converts_offsets(self):
        plus3 = datetime(2026, 12, 20, 12, 0, 0,
                         tzinfo=timezone(timedelta(hours=3)))
        self.assertEqual(timeutil.iso_utc(plus3), "2026-12-20T09:00:00+00:00")
        utc = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(timeutil.iso_utc(utc), "2026-12-20T10:00:00+00:00")

    def test_parse_time_defaults_to_utc(self):
        for raw in ("2026-12-20T10:00:00", "2026-12-20T10:00:00Z",
                    "2026-12-20 10:00:00", "2026-12-20T10:00:00+00:00"):
            dt = timeutil.parse_time(raw)
            self.assertEqual(dt, datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc), raw)
            self.assertEqual(dt.utcoffset(), timedelta(0))
        self.assertEqual(
            timeutil.parse_time(datetime(2026, 12, 20, 10, 0, 0)),
            datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(
            timeutil.parse_time("2026-12-20T13:00:00+03:00"),
            datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc),
        )
        # aware-значение с другим поясом приводится к UTC, а не считается naive
        self.assertEqual(
            timeutil.parse_time(
                datetime(2026, 12, 20, 13, 0, 0,
                         tzinfo=timezone(timedelta(hours=3))),
                naive="local",
            ),
            datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc),
        )

    def test_parse_time_local_naive_uses_system_zone(self):
        naive = datetime(2026, 12, 20, 12, 0, 0)
        expected = naive.astimezone().astimezone(timezone.utc)
        self.assertEqual(timeutil.parse_time(naive, naive="local"), expected)
        self.assertEqual(
            timeutil.parse_time("2026-12-20T12:00:00", naive="local"), expected
        )
        # Z и явный офсет не зависят от системного пояса
        self.assertEqual(
            timeutil.parse_time("2026-12-20T12:00:00Z", naive="local"),
            datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc),
        )

    def test_parse_time_rejects_unknown_naive_mode(self):
        with self.assertRaises(ValueError):
            timeutil.parse_time("2026-12-20T10:00:00", naive="bogus")
        with self.assertRaises(ValueError):
            timeutil.parse_time("not-a-date")
        with self.assertRaises(ValueError):
            timeutil.parse_time(None)

    def test_cleanup_treats_naive_registry_timestamps_as_local(self):
        fresh = (datetime.now() - timedelta(days=1)).replace(microsecond=0)
        old = (datetime.now() - timedelta(days=120)).replace(microsecond=0)
        known = {
            "192.168.0.1": {"last_seen": old.isoformat(timespec="seconds")},
            "192.168.0.2": {"last_seen": fresh.isoformat(timespec="seconds")},
            "192.168.0.3": {"last_seen": None},
        }
        with self.assertLogs("ncheck.state", level="INFO"):
            result = state.cleanup_known_devices(known, retention_days=90)
        self.assertIn("192.168.0.2", result)
        self.assertIn("192.168.0.2", result)
        self.assertIn("192.168.0.3", result)

    def test_upsert_device_defaults_to_utc(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ncheck.db")
            db.init_db(path)
            conn = db.get_connection(path)
            try:
                device_id = db.upsert_device(
                    conn, "192.168.0.10", ["aa:bb:cc:dd:ee:10"], {"hostname": "pc"},
                )
                conn.commit()
                device = conn.execute(
                    "SELECT first_seen, last_seen FROM devices WHERE id = ?",
                    (device_id,),
                ).fetchone()
                mac = conn.execute(
                    "SELECT first_seen, last_seen FROM mac_addresses WHERE device_id = ?",
                    (device_id,),
                ).fetchone()
            finally:
                conn.close()
            for value in (device["first_seen"], device["last_seen"],
                          mac["first_seen"], mac["last_seen"]):
                self.assertTrue(value.endswith("+00:00"), value)
                self.assertEqual(timeutil.parse_time(value).utcoffset(), timedelta(0))

    def test_save_snapshot_writes_utc_for_runs_devices_and_events(self):
        stamp = "2026-12-20T09:15:30+00:00"
        snapshot = make_snapshot([
            make_device("192.168.0.10", status=STATUS_CONFLICT,
                        macs=["AA:BB:CC:DD:EE:10", "AA:BB:CC:DD:EE:11"],
                        last_seen=stamp),
        ], timestamp=stamp)
        fallback = make_snapshot([], timestamp=None)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ncheck.db")
            db.save_snapshot_to_db(snapshot, db_path=path)
            db.save_snapshot_to_db(fallback, db_path=path)
            conn = db.get_connection(path)
            try:
                runs = conn.execute(
                    "SELECT started_at, finished_at FROM scan_runs ORDER BY id"
                ).fetchall()
                device = conn.execute(
                    "SELECT first_seen, last_seen FROM devices"
                ).fetchone()
                mac = conn.execute(
                    "SELECT first_seen, last_seen FROM mac_addresses"
                ).fetchone()
                event = conn.execute(
                    "SELECT created_at, event_type, ip FROM events"
                ).fetchone()
            finally:
                conn.close()
        self.assertEqual(runs[0]["started_at"], stamp)
        self.assertEqual(runs[0]["finished_at"], stamp)
        self.assertEqual(device["last_seen"], stamp)
        self.assertEqual(device["first_seen"], stamp)
        self.assertEqual(mac["last_seen"], stamp)
        self.assertEqual(mac["first_seen"], stamp)
        self.assertEqual(event["event_type"], "IP_CONFLICT")
        self.assertEqual(event["ip"], "192.168.0.10")
        # created_at конфликта — момент записи в БД (UTC), а не timestamp
        # снимка: конфликт фиксируется фактическим сканом (этап 3.3).
        self.assertTrue(event["created_at"].endswith("+00:00"), event["created_at"])
        self.assertLessEqual(
            abs((timeutil.parse_time(event["created_at"]) - timeutil.utc_now()).total_seconds()),
            60,
        )
        for run in runs:
            for key in ("started_at", "finished_at"):
                self.assertTrue(run[key].endswith("+00:00"), run[key])
                timeutil.parse_time(run[key])
        self.assertNotEqual(runs[1]["finished_at"], "2026-12-20T09:15:30+00:00")

    def test_scanner_snapshot_timestamp_is_utc(self):
        with mock.patch.object(scanner, "arp_scan",
                               return_value={"192.168.0.10": ["AA:BB:CC:DD:EE:10"]}), \
                mock.patch.object(scanner, "enrich_devices",
                                  side_effect=fake_enrich_devices), \
                mock.patch.object(scanner, "is_wsl", return_value=False):
            with self.assertLogs("ncheck.scanner", level="INFO"):
                snapshot, online = scanner.build_snapshot(
                    "192.168.0.0/24", {}, enable_ports=False, passive_timeout=0,
                )
        stamp = snapshot["timestamp"]
        self.assertTrue(stamp.endswith("+00:00"), stamp)
        self.assertEqual(timeutil.parse_time(stamp).utcoffset(), timedelta(0))
        self.assertEqual(online[0]["last_seen"], stamp)
        self.assertEqual(snapshot["devices"][0]["last_seen"], stamp)

    def test_inspect_timestamp_is_utc(self):
        from ncheck import inspect as inspect_mod

        with mock.patch.object(inspect_mod, "arp_probe_single", return_value=[]), \
                mock.patch.object(inspect_mod, "enrich_device",
                                  return_value=dict(EMPTY_PROFILE, hostname="pc")), \
                mock.patch.object(inspect_mod, "is_wsl", return_value=False), \
                mock.patch.object(inspect_mod, "HAS_NMAP", False), \
                mock.patch.object(inspect_mod, "HAS_SNMPGET", False), \
                mock.patch.object(inspect_mod, "HAS_IMPACKET", False):
            with self.assertLogs("ncheck.inspect", level="INFO"):
                result = inspect_mod.inspect_one_ip(
                    "192.168.0.10", "192.168.0.0/24", {}, [], 0, None,
                    "fast", "1-1024", "-T4",
                )
        self.assertTrue(result["timestamp"].endswith("+00:00"), result["timestamp"])
        self.assertEqual(timeutil.parse_time(result["timestamp"]).utcoffset(),
                         timedelta(0))
        self.assertIn("+00:00", result["timestamp"])

    def test_migration_converts_legacy_timestamps_and_is_idempotent(self):
        naive_local = "2026-12-20T12:00:00"
        local_as_utc = timeutil.parse_time(naive_local, naive="local").isoformat()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "legacy.db")
            db.init_db(path)
            conn = db.get_connection(path)
            try:
                conn.executemany(
                    "INSERT INTO devices (uid, first_seen, last_seen) VALUES (?, ?, ?)",
                    [
                        ("mac:AA", naive_local, "2026-12-20T10:00:00Z"),
                        ("mac:BB", "2026-12-20T15:00:00+03:00", "2026-12-20T10:00:00+00:00"),
                        ("mac:CC", "not-a-date", ""),
                        ("mac:DD", None, None),
                    ],
                )
                ids = {row["uid"]: row["id"] for row in conn.execute("SELECT id, uid FROM devices")}
                conn.executemany(
                    "INSERT INTO mac_addresses (device_id, mac, first_seen, last_seen) "
                    "VALUES (?, ?, ?, ?)",
                    [
                        (ids["mac:AA"], "AA:BB:CC:DD:EE:01", naive_local,
                         "2026-12-20T10:00:00+00:00"),
                        (ids["mac:BB"], "AA:BB:CC:DD:EE:02", None, "garbage"),
                    ],
                )
                conn.executemany(
                    "INSERT INTO assets (device_id, updated_at) VALUES (?, ?)",
                    [(ids["mac:AA"], naive_local), (ids["mac:BB"], None)],
                )
                conn.executemany(
                    "INSERT INTO scan_runs (started_at, finished_at, subnet, mode) "
                    "VALUES (?, ?, ?, ?)",
                    [
                        (naive_local, "2026-12-20T10:00:00Z", "192.168.0.0/24", "scan"),
                        (None, "", "192.168.0.0/24", "scan"),
                    ],
                )
                conn.executemany(
                    "INSERT INTO events (created_at, event_type, device_id, ip, details) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [
                        ("2026-12-20 10:00:00", "LEGACY", None, None, None),
                        ("2026-12-20T10:00:00+00:00", "UTC", None, None, None),
                        ("2026-12-20T13:00:00+03:00", "OFFSET", None, None, None),
                        ("not-a-date", "BROKEN", None, None, None),
                        (None, "EMPTY", None, None, None),
                    ],
                )
                conn.commit()
            finally:
                conn.close()

            with self.assertLogs("ncheck.db", level="INFO"):
                counts = db.migrate_timestamps_to_utc(path)
            self.assertEqual(counts, {
                "devices": 3, "mac_addresses": 1, "assets": 1,
                "scan_runs": 2, "events": 2, "total": 9,
            })

            def snapshot_rows():
                conn = db.get_connection(path)
                try:
                    return {
                        "devices": [tuple(r) for r in conn.execute(
                            "SELECT uid, first_seen, last_seen FROM devices ORDER BY id")],
                        "macs": [tuple(r) for r in conn.execute(
                            "SELECT mac, first_seen, last_seen FROM mac_addresses ORDER BY id")],
                        "assets": [tuple(r) for r in conn.execute(
                            "SELECT device_id, updated_at FROM assets ORDER BY device_id")],
                        "runs": [tuple(r) for r in conn.execute(
                            "SELECT started_at, finished_at FROM scan_runs ORDER BY id")],
                        "events": [tuple(r) for r in conn.execute(
                            "SELECT event_type, created_at FROM events ORDER BY id")],
                    }
                finally:
                    conn.close()

            rows = snapshot_rows()
            self.assertEqual(rows["devices"], [
                ("mac:AA", local_as_utc, "2026-12-20T10:00:00+00:00"),
                ("mac:BB", "2026-12-20T12:00:00+00:00", "2026-12-20T10:00:00+00:00"),
                ("mac:CC", "not-a-date", ""),
                ("mac:DD", None, None),
            ])
            self.assertEqual(rows["macs"], [
                ("AA:BB:CC:DD:EE:01", local_as_utc, "2026-12-20T10:00:00+00:00"),
                ("AA:BB:CC:DD:EE:02", None, "garbage"),
            ])
            self.assertEqual(rows["assets"], [
                (ids["mac:AA"], local_as_utc), (ids["mac:BB"], None),
            ])
            self.assertEqual(rows["runs"], [
                (local_as_utc, "2026-12-20T10:00:00+00:00"), (None, ""),
            ])
            self.assertEqual(rows["events"], [
                ("LEGACY", "2026-12-20T10:00:00+00:00"),
                ("UTC", "2026-12-20T10:00:00+00:00"),
                ("OFFSET", "2026-12-20T10:00:00+00:00"),
                ("BROKEN", "not-a-date"),
                ("EMPTY", None),
            ])

            with self.assertLogs("ncheck.db", level="INFO") as captured:
                again = db.migrate_timestamps_to_utc(path)
            self.assertTrue(all(v == 0 for v in again.values()), again)
            self.assertEqual(snapshot_rows(), rows)
            self.assertIn("пропущено нечитаемых значений", "\n".join(captured.output))

    def test_migration_does_not_create_missing_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "missing.db")
            counts = db.migrate_timestamps_to_utc(path)
            self.assertFalse(os.path.exists(path))
            self.assertEqual(counts["total"], 0)
            self.assertTrue(all(v == 0 for v in counts.values()))

    def test_admin_cli_fix_time_reports_counts_and_missing_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "cli.db")
            with mock.patch.object(db, "get_db_path", return_value=Path(path)):
                with redirect_stdout(io.StringIO()) as out:
                    code = admin_cli.main(["db", "fix-time"])
                self.assertEqual(code, 0)
                self.assertIn("База данных ещё не создана", out.getvalue())
                self.assertFalse(os.path.exists(path))

                db.init_db(path)
                conn = db.get_connection(path)
                try:
                    conn.execute(
                        "INSERT INTO devices (uid, first_seen, last_seen) VALUES (?, ?, ?)",
                        ("ip:192.168.0.10", "2026-12-20T12:00:00", "2026-12-20T12:00:00"),
                    )
                    conn.commit()
                finally:
                    conn.close()
                with redirect_stdout(io.StringIO()) as out:
                    code = admin_cli.main(["db", "fix-time"])
                self.assertEqual(code, 0)
                text = out.getvalue()
                self.assertIn("Обновлено значений: 2", text)
                self.assertIn("devices", text)

                with redirect_stdout(io.StringIO()) as out:
                    code = admin_cli.main(["db", "fix-time"])
                self.assertEqual(code, 0)
                self.assertIn("Обновлено значений: 0", out.getvalue())

    def test_store_uses_shared_timeutil_and_writes_utc(self):
        self.assertIs(store.utc_now, timeutil.utc_now)
        self.assertIs(store.iso_utc, timeutil.iso_utc)
        self.assertIs(store.parse_time, timeutil.parse_time)
        payload = {
            "schema_version": 1,
            "collected_at": "2026-12-20T09:00:00+00:00",
            "agent_version": "2.1.0.dev1",
            "inventory": {
                "hostname": "agent-host",
                "primary_ip": "192.168.0.10",
                "macs": ["AA:BB:CC:DD:EE:10"],
                "os_family": "linux",
                "os_name": "Ubuntu",
                "os_version": "24.04",
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "server.db")
            store.init_server_db(path)
            conn = db.get_connection(path)
            try:
                created = "2026-12-20T09:00:00+00:00"
                request = store.create_enroll_request(
                    conn, "rid-time", hostname="agent-host",
                    ttl_hours=1, now=created,
                )
                self.assertEqual(request["expires_at"],
                                 "2026-12-20T10:00:00+00:00")
                request_row = conn.execute(
                    "SELECT created_at, expires_at FROM agent_enroll_requests"
                ).fetchone()
                self.assertEqual(request_row["created_at"], created)
                self.assertEqual(request_row["expires_at"],
                                 request["expires_at"])

                store.approve_enroll_request(conn, "rid-time", now=created)
                state = store.get_enroll_request(conn, "rid-time")
                self.assertEqual(state["decided_at"], created)
                agent = store.authenticate_agent(conn, state["agent_token"])
                self.assertEqual(agent["created_at"], created)

                received = "2026-12-20T09:05:00+00:00"
                result = store.record_agent_report(
                    conn, agent, payload, remote_ip="192.168.0.10", now=received,
                )
                self.assertEqual(result["received_at"], received)
                self.assertTrue(result["accepted"])
                self.assertIsNotNone(result["device_id"])
                agent_row = conn.execute(
                    "SELECT last_seen, latest_collected_at FROM agents WHERE id = ?",
                    (agent["id"],),
                ).fetchone()
                self.assertEqual(agent_row["last_seen"], received)
                self.assertEqual(agent_row["latest_collected_at"], payload["collected_at"])
                report = conn.execute(
                    "SELECT received_at, collected_at FROM agent_reports"
                ).fetchone()
                self.assertEqual(report["received_at"], received)
                self.assertEqual(report["collected_at"], payload["collected_at"])
                device = conn.execute(
                    "SELECT first_seen, last_seen FROM devices WHERE id = ?",
                    (result["device_id"],),
                ).fetchone()
                self.assertEqual(device["last_seen"], received)
                self.assertTrue(device["first_seen"].endswith("+00:00"))

                # naive-время сервер по-прежнему трактует как UTC
                store.create_enroll_request(
                    conn, "rid-naive", hostname="naive-host",
                    ttl_hours=1, now="2026-12-20T12:00:00",
                )
                naive_row = conn.execute(
                    "SELECT expires_at FROM agent_enroll_requests"
                    " WHERE request_id = ?", ("rid-naive",)
                ).fetchone()
                self.assertEqual(naive_row["expires_at"],
                                 "2026-12-20T13:00:00+00:00")
                agents = store.list_agents(conn, now="2026-12-20T09:06:00+00:00")
                self.assertEqual(agents[0]["status"], "online")
                overview = store.build_overview(conn, now="2026-12-20T12:00:00+03:00")
                self.assertEqual(overview["time"], "2026-12-20T09:00:00+00:00")
            finally:
                conn.close()


class SchemaMigrationTests(unittest.TestCase):
    """Подэтап 1.5: версионирование схемы и безопасные миграции."""

    @staticmethod
    def _tables(conn):
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
            " AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        return {row[0] for row in rows}

    @staticmethod
    def _columns(conn, table):
        return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}

    def test_new_database_gets_version_and_reinit_is_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "new.db")
            self.assertEqual(db.SCHEMA_VERSION, db.MIGRATIONS[-1][0])
            self.assertEqual(db.init_db(path), list(range(1, db.SCHEMA_VERSION + 1)))

            conn = db.get_connection(path)
            try:
                self.assertEqual(db.current_schema_version(conn), db.SCHEMA_VERSION)
                self.assertEqual(db.pending_migrations(conn), [])
                self.assertTrue({
                    "devices", "mac_addresses", "assets", "labels",
                    "events", "scan_runs", "scan_devices",
                } <= self._tables(conn))
                conn.execute(
                    "INSERT INTO devices (uid, hostname) VALUES (?, ?)",
                    ("ip:192.168.0.10", "host-10"),
                )
                conn.commit()
            finally:
                conn.close()

            # Повторный вызов ничего не применяет и не делает резервных копий.
            self.assertEqual(db.init_db(path), [])
            self.assertEqual(os.listdir(tmp), ["new.db"])

            conn = db.get_connection(path)
            try:
                self.assertEqual(db.current_schema_version(conn), db.SCHEMA_VERSION)
                row = conn.execute("SELECT hostname FROM devices").fetchone()
                self.assertEqual(row["hostname"], "host-10")
            finally:
                conn.close()

    def test_legacy_unversioned_database_is_upgraded_with_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "legacy.db")
            # База, созданная прежней версией: таблицы есть, user_version = 0.
            conn = sqlite3.connect(path)
            try:
                conn.executescript(db.BASE_SCHEMA)
                conn.execute(
                    "INSERT INTO devices (id, uid, hostname, current_ip)"
                    " VALUES (7, 'mac:AA:BB:CC:DD:EE:01', 'old-host', '192.168.0.10')"
                )
                conn.execute(
                    "INSERT INTO mac_addresses (device_id, mac) VALUES (7, 'AA:BB:CC:DD:EE:01')"
                )
                conn.execute(
                    "INSERT INTO assets (device_id, inventory_number) VALUES (7, 'INV-1')"
                )
                conn.commit()
                version = conn.execute("PRAGMA user_version").fetchone()[0]
                self.assertEqual(version, 0)
            finally:
                conn.close()

            self.assertEqual(db.init_db(path), list(range(1, db.SCHEMA_VERSION + 1)))

            backup = path + ".v0.bak"
            self.assertTrue(os.path.exists(backup))
            conn = sqlite3.connect(backup)
            try:
                self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 0)
                self.assertEqual(
                    conn.execute("SELECT hostname FROM devices WHERE id = 7").fetchone()[0],
                    "old-host",
                )
                self.assertEqual(
                    conn.execute("SELECT COUNT(*) FROM mac_addresses").fetchone()[0], 1
                )
            finally:
                conn.close()

            conn = db.get_connection(path)
            try:
                self.assertEqual(db.current_schema_version(conn), db.SCHEMA_VERSION)
                row = conn.execute("SELECT * FROM devices WHERE id = 7").fetchone()
                self.assertEqual(row["hostname"], "old-host")
                self.assertEqual(row["current_ip"], "192.168.0.10")
                self.assertEqual(
                    conn.execute("SELECT mac FROM mac_addresses WHERE device_id = 7").fetchone()[0],
                    "AA:BB:CC:DD:EE:01",
                )
                self.assertEqual(
                    conn.execute(
                        "SELECT inventory_number FROM assets WHERE device_id = 7"
                    ).fetchone()[0],
                    "INV-1",
                )
            finally:
                conn.close()

    def test_step_migration_n_to_n_plus_one_keeps_data(self):
        # Динамическая «следующая» версия: реальная схема может расти,
        # тест моделирует миграцию N -> N+1 поверх текущего состояния.
        v_cur = db.SCHEMA_VERSION
        v_next = v_cur + 1
        next_sql = "\n".join((
            "ALTER TABLE devices ADD COLUMN firmware TEXT DEFAULT '';",
            "CREATE TABLE IF NOT EXISTS device_notes (id INTEGER PRIMARY KEY, note TEXT);",
        ))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "step.db")
            db.init_db(path)
            conn = db.get_connection(path)
            try:
                conn.execute(
                    "INSERT INTO devices (uid, hostname) VALUES ('ip:192.168.0.10', 'host-10')"
                )
                conn.commit()
            finally:
                conn.close()

            with mock.patch.object(db, "MIGRATIONS", db.MIGRATIONS + ((v_next, next_sql),)), \
                    mock.patch.object(db, "SCHEMA_VERSION", v_next):
                self.assertEqual(db.init_db(path), [v_next])
                self.assertEqual(db.init_db(path), [])

            backup = path + f".v{v_cur}.bak"
            self.assertTrue(os.path.exists(backup))
            conn = sqlite3.connect(backup)
            try:
                self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], v_cur)
                self.assertIn("model", self._columns(conn, "devices"))
                self.assertEqual(
                    conn.execute("SELECT hostname FROM devices").fetchone()[0], "host-10"
                )
            finally:
                conn.close()

            conn = db.get_connection(path)
            try:
                self.assertEqual(db.current_schema_version(conn), v_next)
                self.assertIn("model", self._columns(conn, "devices"))
                self.assertIn("device_notes", self._tables(conn))
                self.assertEqual(
                    conn.execute("SELECT hostname FROM devices").fetchone()[0], "host-10"
                )
            finally:
                conn.close()

            # Старый код (версия схемы ниже v_next) отказывается работать
            # с базой версии v_next.
            with self.assertRaises(db.SchemaVersionError):
                db.init_db(path)

    def test_failed_migration_rolls_back_and_keeps_version(self):
        v_cur = db.SCHEMA_VERSION
        v_next = v_cur + 1
        broken_sql = (
            "ALTER TABLE devices ADD COLUMN extra TEXT DEFAULT '';\n"
            "INSERT INTO missing_table (x) VALUES (1);"
        )
        good_sql = "ALTER TABLE devices ADD COLUMN extra TEXT DEFAULT '';"
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "broken.db")
            db.init_db(path)
            conn = db.get_connection(path)
            try:
                conn.execute(
                    "INSERT INTO devices (uid, hostname) VALUES ('ip:192.168.0.10', 'host-10')"
                )
                conn.commit()
            finally:
                conn.close()

            with mock.patch.object(db, "MIGRATIONS", db.MIGRATIONS + ((v_next, broken_sql),)), \
                    mock.patch.object(db, "SCHEMA_VERSION", v_next):
                with self.assertRaises(sqlite3.OperationalError):
                    db.init_db(path)

            conn = db.get_connection(path)
            try:
                self.assertEqual(db.current_schema_version(conn), v_cur)
                self.assertIn("notes", self._columns(conn, "devices"))
                self.assertEqual(
                    conn.execute("SELECT hostname FROM devices").fetchone()[0], "host-10"
                )
            finally:
                conn.close()

            # После исправления миграции обновление проходит штатно.
            with mock.patch.object(db, "MIGRATIONS", db.MIGRATIONS + ((v_next, good_sql),)), \
                    mock.patch.object(db, "SCHEMA_VERSION", v_next):
                self.assertEqual(db.init_db(path), [v_next])
            conn = db.get_connection(path)
            try:
                self.assertEqual(db.current_schema_version(conn), v_next)
                self.assertIn("notes", self._columns(conn, "devices"))
            finally:
                conn.close()

    def test_newer_database_version_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "future.db")
            db.init_db(path)
            conn = db.get_connection(path)
            try:
                conn.execute(
                    "INSERT INTO devices (uid, hostname) VALUES ('ip:192.168.0.10', 'host-10')"
                )
                conn.execute("PRAGMA user_version = 99")
                conn.commit()
            finally:
                conn.close()

            with self.assertRaises(db.SchemaVersionError):
                db.init_db(path)

            conn = db.get_connection(path)
            try:
                self.assertEqual(db.current_schema_version(conn), 99)
                self.assertEqual(
                    conn.execute("SELECT hostname FROM devices").fetchone()[0], "host-10"
                )
            finally:
                conn.close()

    def test_server_db_tracks_versions_separately_from_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "server.db")
            self.assertEqual(store.SERVER_SCHEMA_VERSION, store.SERVER_MIGRATIONS[-1][0])
            self.assertEqual(
                store.init_server_db(path),
                {"client": list(range(1, db.SCHEMA_VERSION + 1)),
                 "server": list(range(1, store.SERVER_SCHEMA_VERSION + 1))},
            )

            conn = db.get_connection(path)
            try:
                self.assertEqual(db.current_schema_version(conn), db.SCHEMA_VERSION)
                self.assertEqual(store.server_schema_version(conn), store.SERVER_SCHEMA_VERSION)
                self.assertTrue({
                    "agents", "agent_enroll_requests", "agent_reports",
                    "schema_meta", "api_keys", "audit_log",
                } <= self._tables(conn))
                store.create_enroll_request(
                    conn, "rid-keep", hostname="keep-me",
                    now="2026-12-20T09:00:00+00:00",
                )
            finally:
                conn.close()

            # Повторные вызовы обеих инициализаций идемпотентны.
            self.assertEqual(store.init_server_db(path), {"client": [], "server": []})
            self.assertEqual(db.init_db(path), [])

            conn = db.get_connection(path)
            try:
                self.assertEqual(db.current_schema_version(conn), db.SCHEMA_VERSION)
                self.assertEqual(store.server_schema_version(conn), store.SERVER_SCHEMA_VERSION)
                row = conn.execute(
                    "SELECT hostname FROM agent_enroll_requests"
                    " WHERE request_id = ?", ("rid-keep",)
                ).fetchone()
                self.assertEqual(row["hostname"], "keep-me")
                self.assertIn("agents", self._tables(conn))
            finally:
                conn.close()
            self.assertEqual(os.listdir(tmp), ["server.db"])

    def test_legacy_server_db_without_meta_is_upgraded_with_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "srv.db")
            db.init_db(path)
            conn = db.get_connection(path)
            try:
                # Прежняя init_server_db: таблицы есть, schema_meta ещё нет.
                conn.executescript(store.SERVER_SCHEMA)
                conn.execute(
                    "INSERT INTO agent_enrollment_tokens"
                    " (token_hash, label, created_at, expires_at)"
                    " VALUES ('h1', 'legacy', '2026-12-20T09:00:00+00:00',"
                    " '2026-12-20T10:00:00+00:00')"
                )
                conn.commit()
                self.assertIn("agents", self._tables(conn))
            finally:
                conn.close()

            self.assertEqual(
                store.init_server_db(path),
                {"client": [],
                 "server": list(range(1, store.SERVER_SCHEMA_VERSION + 1))},
            )

            backup = path + ".server-v0.bak"
            self.assertTrue(os.path.exists(backup))
            conn = sqlite3.connect(backup)
            try:
                self.assertIn("agents", self._tables(conn))
                self.assertEqual(
                    conn.execute("SELECT label FROM agent_enrollment_tokens").fetchone()[0],
                    "legacy",
                )
            finally:
                conn.close()

            conn = db.get_connection(path)
            try:
                self.assertEqual(
                    store.server_schema_version(conn), store.SERVER_SCHEMA_VERSION
                )
                self.assertEqual(db.current_schema_version(conn), db.SCHEMA_VERSION)
                self.assertEqual(
                    conn.execute("SELECT label FROM agent_enrollment_tokens").fetchone()["label"],
                    "legacy",
                )
            finally:
                conn.close()

    def test_server_step_migration_and_rollback(self):
        # Синтетическая следующая версия (3): реальная серверная схема
        # уже содержит v1 (агенты) и v2 (ключи/аудит, этап 4.1).
        v_next = store.SERVER_SCHEMA_VERSION + 1
        next_sql = "ALTER TABLE agents ADD COLUMN note TEXT DEFAULT '';"
        broken_sql = (
            "ALTER TABLE agents ADD COLUMN note TEXT DEFAULT '';\n"
            "INSERT INTO missing_table (x) VALUES (1);"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "srv-step.db")
            store.init_server_db(path)
            conn = db.get_connection(path)
            try:
                conn.execute(
                    "INSERT INTO agents (agent_id, token_hash, hostname, created_at)"
                    " VALUES ('agt_1', 'th1', 'agent-host', '2026-12-20T09:00:00+00:00')"
                )
                conn.commit()
            finally:
                conn.close()

            with (
                mock.patch.object(
                    store, "SERVER_MIGRATIONS",
                    store.SERVER_MIGRATIONS + ((v_next, broken_sql),)
                ),
                mock.patch.object(store, "SERVER_SCHEMA_VERSION", v_next)
            ):
                with self.assertRaises(sqlite3.OperationalError):
                    store.init_server_db(path)
            conn = db.get_connection(path)
            try:
                self.assertEqual(
                    store.server_schema_version(conn), store.SERVER_SCHEMA_VERSION
                )
                self.assertEqual(db.current_schema_version(conn), db.SCHEMA_VERSION)
                self.assertIn("hostname", self._columns(conn, "agents"))
                self.assertEqual(
                    conn.execute("SELECT hostname FROM agents").fetchone()[0], "agent-host"
                )
            finally:
                conn.close()

            with (
                mock.patch.object(
                    store, "SERVER_MIGRATIONS",
                    store.SERVER_MIGRATIONS + ((v_next, next_sql),)
                ),
                mock.patch.object(store, "SERVER_SCHEMA_VERSION", v_next)
            ):
                self.assertEqual(
                    store.init_server_db(path),
                    {"client": [], "server": [v_next]},
                )
                self.assertEqual(
                    store.init_server_db(path),
                    {"client": [], "server": []},
                )
            self.assertTrue(
                os.path.exists(path + f".server-v{store.SERVER_SCHEMA_VERSION}.bak")
            )

            conn = db.get_connection(path)
            try:
                self.assertEqual(store.server_schema_version(conn), v_next)
                self.assertEqual(db.current_schema_version(conn), db.SCHEMA_VERSION)
                self.assertIn("hostname", self._columns(conn, "agents"))
                self.assertEqual(
                    conn.execute("SELECT hostname FROM agents").fetchone()[0], "agent-host"
                )
            finally:
                conn.close()

    def test_admin_cli_db_status_init_and_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cli.db"
            with mock.patch.object(db, "get_db_path", return_value=path):
                with redirect_stdout(io.StringIO()) as out:
                    code = admin_cli.main(["db", "status"])
                self.assertEqual(code, 0)
                self.assertIn("База данных ещё не создана", out.getvalue())
                self.assertFalse(path.exists())

                with redirect_stdout(io.StringIO()) as out:
                    code = admin_cli.main(["db", "init"])
                self.assertEqual(code, 0)
                text = out.getvalue()
                self.assertIn(f"Версия схемы: {db.SCHEMA_VERSION}", text)
                self.assertIn("Применены миграции: v1", text)

                with redirect_stdout(io.StringIO()) as out:
                    code = admin_cli.main(["db", "status"])
                self.assertEqual(code, 0)
                text = out.getvalue()
                self.assertIn(
                    f"Версия схемы: {db.SCHEMA_VERSION} (актуальная: {db.SCHEMA_VERSION})",
                    text,
                )
                self.assertIn("Версия схемы:", text)
                self.assertIn("Версия схемы:", text)

                # Делаем базу «старой»: снимаем версию и добавляем данные.
                conn = db.get_connection(path)
                try:
                    conn.execute("PRAGMA user_version = 0")
                    conn.execute(
                        "INSERT INTO devices (uid, hostname) VALUES ('ip:192.168.0.10', 'host-10')"
                    )
                    conn.commit()
                finally:
                    conn.close()

                with redirect_stdout(io.StringIO()) as out:
                    code = admin_cli.main(["db", "status"])
                self.assertEqual(code, 0)
                self.assertIn("Требуется обновление: ncheck db upgrade", out.getvalue())

                with redirect_stdout(io.StringIO()) as out:
                    code = admin_cli.main(["db", "upgrade"])
                self.assertEqual(code, 0)
                self.assertIn("Применены миграции: v1", out.getvalue())
                self.assertTrue((Path(tmp) / "cli.db.v0.bak").exists())

                with redirect_stdout(io.StringIO()) as out:
                    code = admin_cli.main(["db", "upgrade"])
                self.assertEqual(code, 0)
                self.assertIn("Схема уже актуальна", out.getvalue())

                conn = db.get_connection(path)
                try:
                    self.assertEqual(db.current_schema_version(conn), db.SCHEMA_VERSION)
                    self.assertEqual(
                        conn.execute("SELECT hostname FROM devices").fetchone()[0],
                        "host-10",
                    )
                    # Серверная версия отображается, только если она есть.
                    store.migrate_server_schema(conn, path)
                finally:
                    conn.close()

                with redirect_stdout(io.StringIO()) as out:
                    code = admin_cli.main(["db", "status"])
                self.assertEqual(code, 0)
                self.assertIn(
                    f"Версия схемы сервера: {store.SERVER_SCHEMA_VERSION}",
                    out.getvalue(),
                )

                # База новее программы: init/upgrade сообщают об этом и не падают.
                conn = db.get_connection(path)
                try:
                    conn.execute("PRAGMA user_version = 99")
                    conn.commit()
                finally:
                    conn.close()
                for command in ("init", "upgrade"):
                    with redirect_stdout(io.StringIO()) as out:
                        code = admin_cli.main(["db", command])
                    self.assertEqual(code, 1)
                    self.assertIn("новее программы", out.getvalue())


class DbSourceTests(unittest.TestCase):
    """Этап 1.3 (R3): реестр и история читаются из SQLite, а не из JSON."""

    def test_missing_db_returns_empty_and_is_not_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "missing.db")
            self.assertEqual(db.load_known_devices_from_db(path), {})
            self.assertEqual(db.load_history_from_db(path), [])
            self.assertIsNone(db.load_previous_snapshot_from_db(path))
            self.assertFalse(os.path.exists(path))

    def test_registry_roundtrip_from_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "test.db")
            online = make_device(
                "192.168.0.10",
                macs=["AA:BB:CC:DD:EE:01"],
                hostname="host-10",
                open_ports=[{"port": 80, "service": "http"}],
                banners={"http": {"80": {"server": "Test"}}},
                snmp={"sysDescr": "Test"},
                last_seen="2026-12-26T10:00:00",
            )
            offline = make_device(
                "192.168.0.99",
                macs=["AA:BB:CC:DD:EE:02"],
                hostname="old-host",
                status=STATUS_OFFLINE,
                last_seen="2026-12-20T10:00:00",
            )
            snapshot = make_snapshot([online, offline],
                                     timestamp="2026-12-26T10:00:00")
            db.init_db(path)
            db.save_snapshot_to_db(snapshot, db_path=path, mode="scan")

            known = db.load_known_devices_from_db(path)
            self.assertEqual(set(known), {"192.168.0.10", "192.168.0.99"})

            entry = known["192.168.0.10"]
            self.assertEqual(entry["hostname"], "host-10")
            self.assertEqual(entry["macs"], ["AA:BB:CC:DD:EE:01"])
            self.assertEqual(entry["last_seen"], "2026-12-26T10:00:00")
            self.assertEqual(entry["open_ports"],
                             [{"port": 80, "service": "http"}])
            self.assertEqual(entry["banners"]["http"]["80"]["server"], "Test")
            self.assertEqual(entry["snmp"], {"sysDescr": "Test"})
            self.assertTrue(entry["first_seen"])

            # Offline-устройство тоже входит в реестр (для следующей
            # секции offline в снимке).
            self.assertEqual(known["192.168.0.99"]["hostname"], "old-host")
            self.assertEqual(known["192.168.0.99"]["last_seen"],
                             "2026-12-20T10:00:00")

    def test_registry_keeps_first_seen_across_scans(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "test.db")
            db.init_db(path)
            snap1 = make_snapshot(
                [make_device("192.168.0.10",
                             macs=["AA:BB:CC:DD:EE:01"],
                             last_seen="2026-12-26T10:00:00")],
                timestamp="2026-12-26T10:00:00")
            snap2 = make_snapshot(
                [make_device("192.168.0.10",
                             macs=["AA:BB:CC:DD:EE:01"],
                             last_seen="2026-12-26T11:00:00")],
                timestamp="2026-12-26T11:00:00")
            db.save_snapshot_to_db(snap1, db_path=path)
            db.save_snapshot_to_db(snap2, db_path=path)

            known = db.load_known_devices_from_db(path)
            entry = known["192.168.0.10"]
            self.assertEqual(entry["first_seen"], "2026-12-26T10:00:00")
            self.assertEqual(entry["last_seen"], "2026-12-26T11:00:00")

    def test_previous_and_history_from_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "test.db")
            db.init_db(path)
            snap1 = make_snapshot(
                [make_device("192.168.0.10", macs=["AA:BB:CC:DD:EE:01"])],
                timestamp="2026-12-26T10:00:00")
            snap2 = make_snapshot(
                [make_device("192.168.0.11", macs=["AA:BB:CC:DD:EE:02"])],
                timestamp="2026-12-26T11:00:00")
            db.save_snapshot_to_db(snap1, db_path=path)
            db.save_snapshot_to_db(snap2, db_path=path)

            prev = db.load_previous_snapshot_from_db(path)
            self.assertEqual(prev["timestamp"], "2026-12-26T11:00:00")
            self.assertEqual(prev["subnet"], "192.168.0.0/24")
            self.assertEqual([d["ip"] for d in prev["devices"]],
                             ["192.168.0.11"])

            history = db.load_history_from_db(path)
            self.assertEqual([s["timestamp"] for s in history],
                             ["2026-12-26T10:00:00", "2026-12-26T11:00:00"])
            self.assertEqual(
                [s["timestamp"]
                 for s in db.load_history_from_db(path, limit=1)],
                ["2026-12-26T11:00:00"])
            self.assertEqual(db.load_history_from_db(path, limit=0), [])


class LoggingTests(unittest.TestCase):
    """Подэтап 1.2: библиотека пишет в logging, а не в stdout."""

    def tearDown(self):
        logging_config.reset_logging()

    def test_scanner_logs_phases_and_keeps_stdout_clean(self):
        with mock.patch.object(scanner, "arp_scan",
                               return_value={"192.168.0.10": ["AA:BB:CC:DD:EE:10"]}), \
                mock.patch.object(scanner, "enrich_devices",
                                  side_effect=fake_enrich_devices), \
                mock.patch.object(scanner, "is_wsl", return_value=False):
            with self.assertLogs("ncheck.scanner", level="INFO") as captured, \
                    redirect_stdout(io.StringIO()) as out:
                scanner.build_snapshot("192.168.0.0/24", {}, enable_ports=False)

        self.assertEqual(out.getvalue(), "")
        joined = "\n".join(captured.output)
        self.assertIn("Фаза 1/4: ARP-сканирование", joined)
        self.assertIn("Фаза 2/4: Обогащение профилей", joined)

    def test_library_modules_have_no_print_outside_self_check(self):
        modules = [
            "scanner", "discovery", "enrichment", "diagnose", "inspect",
            "state", "db", "utils", "reports", "assets", "classifier",
            "settings", "logging_config", "timeutil",
        ]

        def is_main_guard(node):
            return (
                isinstance(node, ast.If)
                and isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Name)
                and node.test.left.id == "__name__"
            )

        for name in modules:
            path = Path(scanner.__file__).with_name(f"{name}.py")
            tree = ast.parse(path.read_text(encoding="utf-8"))
            top_level = [n for n in tree.body if not is_main_guard(n)]
            prints = [
                n.lineno
                for node in top_level
                for n in ast.walk(node)
                if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name)
                and n.func.id == "print"
            ]
            self.assertEqual(prints, [], f"{name}.py: print вне __main__: {prints}")

    def test_configure_logging_writes_file_and_filters_by_level(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "scan.log")
            try:
                with mock.patch("sys.stderr", new=io.StringIO()) as err:
                    logging_config.configure_logging(level=logging.INFO, log_file=log_path)
                    log = logging.getLogger("ncheck.test")
                    log.debug("debug-сообщение")
                    log.info("info-сообщение")
                    log.warning("warning-сообщение")
                    for handler in logging.getLogger("ncheck").handlers:
                        handler.flush()
                    text = Path(log_path).read_text(encoding="utf-8")

                    self.assertNotIn("debug-сообщение", text)
                    self.assertIn("info-сообщение", text)
                    self.assertIn("warning-сообщение", text)
                    self.assertIn("ncheck.test", text)
                    self.assertNotIn("debug-сообщение", err.getvalue())
                    self.assertIn("info-сообщение", err.getvalue())

                    logging_config.configure_logging(level=logging.DEBUG, log_file=log_path)
                    log.debug("debug-теперь-виден")
                    for handler in logging.getLogger("ncheck").handlers:
                        handler.flush()
                    self.assertIn("debug-теперь-виден", Path(log_path).read_text(encoding="utf-8"))
            finally:
                # На Windows открытый FileHandler удерживает scan.log, и
                # TemporaryDirectory.__exit__ не может удалить каталог
                # (WinError 32). tearDown с reset_logging вызывается слишком
                # поздно — уже после удаления временного каталога, поэтому
                # закрываем обработчики здесь, до выхода из with.
                logging_config.reset_logging()

    def test_repeated_configure_does_not_duplicate_handlers(self):
        logging_config.configure_logging(level=logging.INFO)
        logging_config.configure_logging(level=logging.INFO)
        handlers = logging.getLogger("ncheck").handlers
        self.assertEqual(len(handlers), 1)
        self.assertIsInstance(handlers[0], logging.StreamHandler)

    def test_verbose_quiet_flags_and_log_option(self):
        parser = cli._build_parser()
        default = parser.parse_args([])
        self.assertEqual(cli._resolve_log_level(default), logging.INFO)
        self.assertIsNone(default.log)

        verbose = parser.parse_args(["-v"])
        self.assertEqual(cli._resolve_log_level(verbose), logging.DEBUG)
        quiet = parser.parse_args(["--quiet"])
        self.assertEqual(cli._resolve_log_level(quiet), logging.WARNING)
        with redirect_stdout(io.StringIO()), mock.patch("sys.stderr", new=io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                parser.parse_args(["-v", "-q"])
        self.assertEqual(raised.exception.code, 2)

    def test_setup_logging_creates_log_file_and_routes_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "logs", "scan.log")
            try:
                with mock.patch("sys.stderr", new=io.StringIO()) as err:
                    returned = cli._setup_logging(log_path, level=logging.INFO)
                    logging.getLogger("ncheck.scanner").info("сообщение-в-файл")
                    for handler in logging.getLogger("ncheck").handlers:
                        handler.flush()

                self.assertEqual(returned, log_path)
                self.assertIn("сообщение-в-файл", Path(log_path).read_text(encoding="utf-8"))
                self.assertIn("сообщение-в-файл", err.getvalue())
                # Tee удалён: stdout/stderr — обычные потоки, не подменяются.
                self.assertFalse(hasattr(cli, "Tee"))
                self.assertFalse(hasattr(__import__("ncheck.utils", fromlist=["x"]), "Tee"))
            finally:
                # См. комментарий в test_configure_logging_writes_file_and_filters_by_level:
                # закрываем FileHandler до удаления временного каталога (Windows).
                logging_config.reset_logging()

    def test_setup_logging_reports_unopenable_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "not-a-dir"
            blocker.write_text("x", encoding="utf-8")
            bad_path = os.path.join(str(blocker), "scan.log")
            with mock.patch("sys.stderr", new=io.StringIO()) as err:
                returned = cli._setup_logging(bad_path)
            self.assertIsNone(returned)
            self.assertIn("Не удалось открыть лог-файл", err.getvalue())


class ScannerPhaseResultTests(unittest.TestCase):
    """Регресс подэтапа 2.3: состав результата фаз 3b/3c (риск R16).

    Индекс ``by_ip`` должен назначать каждый результат зонда своему
    устройству (поиск за O(1) вместо линейного прохода по online_devices).
    """

    def test_banners_snmp_llmnr_assigned_to_correct_devices(self):
        arp = {
            "192.168.0.10": ["AA:BB:CC:DD:EE:0A"],
            "192.168.0.20": ["AA:BB:CC:DD:EE:14"],
        }
        ports_by_ip = {
            "192.168.0.10": [{"port": 80, "service": "http"}],
            "192.168.0.20": [],
        }

        def fake_enrich(ips, **kwargs):
            return {ip: dict(EMPTY_PROFILE) for ip in ips}

        def fake_gather_banners(ip, ports):
            return {"http": f"banner-{ip}"}

        def fake_snmp(ip):
            return {"sysName": f"snmp-{ip}"}

        def fake_llmnr(ip):
            return f"llmnr-{ip}"

        with mock.patch.object(scanner, "arp_scan", return_value=arp), \
                mock.patch.object(scanner, "enrich_devices",
                                  side_effect=fake_enrich), \
                mock.patch.object(scanner, "is_wsl", return_value=False), \
                mock.patch.object(scanner, "HAS_NMAP", True), \
                mock.patch.object(scanner, "scan_ports_batch",
                                  return_value=ports_by_ip), \
                mock.patch.object(scanner, "gather_banners",
                                  side_effect=fake_gather_banners), \
                mock.patch.object(scanner, "HAS_SNMPGET", True), \
                mock.patch.object(scanner, "snmp_probe",
                                  side_effect=fake_snmp), \
                mock.patch.object(scanner, "HAS_IMPACKET", False), \
                mock.patch.object(scanner, "llmnr_probe",
                                  side_effect=fake_llmnr), \
                mock.patch.object(scanner, "classify_device",
                                  return_value=(None, 0)):
            with self.assertLogs("ncheck.scanner", level="INFO"):
                _snapshot, online = scanner.build_snapshot(
                    "192.168.0.0/24", {}, enable_ports=True,
                    ports_range="80", nmap_args="-T4",
                )

        by_ip = {d["ip"]: d for d in online}
        self.assertEqual(by_ip["192.168.0.10"]["banners"],
                         {"http": "banner-192.168.0.10"})
        self.assertEqual(by_ip["192.168.0.20"]["banners"],
                         {"http": "banner-192.168.0.20"})
        self.assertEqual(by_ip["192.168.0.10"]["snmp"],
                         {"sysName": "snmp-192.168.0.10"})
        self.assertEqual(by_ip["192.168.0.20"]["snmp"],
                         {"sysName": "snmp-192.168.0.20"})
        self.assertEqual(by_ip["192.168.0.10"]["hostname"],
                         "llmnr-192.168.0.10")
        self.assertEqual(by_ip["192.168.0.20"]["hostname"],
                         "llmnr-192.168.0.20")


class ScannerObservabilityTests(unittest.TestCase):
    """Подэтап 2.4: тайминги фаз и итоговая сводка (приёмка 2.4)."""

    def test_phase_timing_logged_and_stdout_clean(self):
        arp = {"192.168.0.10": ["AA:BB:CC:DD:EE:0A"]}

        def fake_enrich(ips, **kwargs):
            return {ip: dict(EMPTY_PROFILE) for ip in ips}

        with mock.patch.object(scanner, "arp_scan", return_value=arp), \
                mock.patch.object(scanner, "enrich_devices",
                                  side_effect=fake_enrich), \
                mock.patch.object(scanner, "is_wsl", return_value=False):
            with self.assertLogs("ncheck.scanner", level="DEBUG") as captured, \
                    redirect_stdout(io.StringIO()) as out:
                scanner.build_snapshot("192.168.0.0/24", {}, enable_ports=False)

        joined = "\n".join(captured.output)
        # Машиночитаемые тайминги фаз (DEBUG) и итоговая сводка (INFO).
        self.assertIn("phase=arp duration=", joined)
        self.assertIn("phase=enrich duration=", joined)
        self.assertIn("phase=scan duration=", joined)
        self.assertIn("online=1", joined)
        # Библиотека не пишет в stdout: перенаправление не ломается.
        self.assertEqual(out.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
