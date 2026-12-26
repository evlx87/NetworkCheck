#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты подэтапа 2.2: батч-обогащение в одном event loop (риск R8).

hostlens мокается: проверяется, что все IP обогащаются в одном event
loop (а не по ``asyncio.run`` на хост) и что батч-функция не ломается,
когда вызывается из уже запущенного event loop.
"""

import asyncio
import unittest
from unittest import mock

from ncheck import enrichment


class _FakeDevice:
    def __init__(self, ip, hostname=None, manufacturer="Acme"):
        self.hostname = hostname or f"host-{ip.rsplit('.', 1)[-1]}"
        self.friendly_name = ""
        self.manufacturer = manufacturer
        self.device_type = ""
        self.model = ""
        self.os = ""
        self.confidence = 0.9


class EnrichDevicesBatchTests(unittest.TestCase):
    """Подэтап 2.2: enrich_devices в одном event loop (R8)."""

    def test_identifies_all_ips_in_one_event_loop(self):
        loops = []

        class FakeHostLens:
            async def identify(self, ip, *, mode="normal"):
                loops.append(asyncio.get_running_loop())
                await asyncio.sleep(0)
                return _FakeDevice(ip)

        ips = [f"192.0.2.{i}" for i in range(1, 11)]
        with mock.patch.object(enrichment, "HAS_HOSTLENS", True), \
                mock.patch.object(enrichment, "_HostLens", FakeHostLens):
            profiles = enrichment.enrich_devices(
                ips, macs_by_ip={ip: [] for ip in ips}, mode="fast"
            )

        self.assertEqual(sorted(profiles), sorted(ips))
        self.assertEqual(len(loops), len(ips))
        # Все identify прошли в одном event loop.
        self.assertTrue(all(loop is loops[0] for loop in loops))
        self.assertEqual(profiles[ips[0]]["manufacturer"], "Acme")
        self.assertEqual(
            set(profiles[ips[0]]), set(enrichment._empty_profile())
        )

    def test_works_inside_running_event_loop(self):
        class FakeHostLens:
            async def identify(self, ip, *, mode="normal"):
                return _FakeDevice(ip, hostname="pc")

        async def _call_in_loop():
            return enrichment.enrich_devices(
                ["192.0.2.50"], macs_by_ip={"192.0.2.50": []}, mode="fast"
            )

        with mock.patch.object(enrichment, "HAS_HOSTLENS", True), \
                mock.patch.object(enrichment, "_HostLens", FakeHostLens):
            # Не должно быть RuntimeError о вложенном asyncio.run.
            profiles = asyncio.run(_call_in_loop())

        self.assertIn("192.0.2.50", profiles)
        self.assertEqual(profiles["192.0.2.50"]["hostname"], "pc")

    def test_semaphore_limits_concurrency(self):
        state = {"in_flight": 0, "max_in_flight": 0}

        class FakeHostLens:
            async def identify(self, ip, *, mode="normal"):
                state["in_flight"] += 1
                state["max_in_flight"] = max(state["max_in_flight"],
                                             state["in_flight"])
                await asyncio.sleep(0.01)
                state["in_flight"] -= 1
                return _FakeDevice(ip)

        ips = [f"192.0.2.{i}" for i in range(1, 7)]
        with mock.patch.object(enrichment, "HAS_HOSTLENS", True), \
                mock.patch.object(enrichment, "_HostLens", FakeHostLens):
            enrichment.enrich_devices(
                ips, macs_by_ip={ip: [] for ip in ips},
                mode="fast", max_concurrent=1,
            )

        self.assertEqual(state["max_in_flight"], 1)

    def test_empty_ip_list_returns_empty(self):
        self.assertEqual(enrichment.enrich_devices([], macs_by_ip={}), {})


if __name__ == "__main__":
    unittest.main()
