#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты подэтапа 2.1: конкурентный ARP по чанкам (риск R17).

``srp`` мокается: scapy на каждый вызов ``srp`` создаёт собственный сокет,
поэтому параллелизм проверяется по числу одновременных вызовов и слиянию
результатов, а не на реальной сети.
"""

import threading
import time
import unittest
from unittest import mock

from scapy.all import ARP

from ncheck import discovery


class _FakeLayer:
    def __init__(self, psrc, hwsrc):
        self.psrc = psrc
        self.hwsrc = hwsrc


class _FakeReceived:
    """Подделка принятого пакета: ``received[ARP].psrc/.hwsrc``."""

    def __init__(self, psrc, hwsrc):
        self._layer = _FakeLayer(psrc, hwsrc)

    def __getitem__(self, layer):
        return self._layer


class _ConcurrencyProbe:
    """Считает максимальное число одновременно исполняемых вызовов."""

    def __init__(self, sleep):
        self._lock = threading.Lock()
        self._sleep = sleep
        self.in_flight = 0
        self.max_in_flight = 0

    def __call__(self, pkt, timeout=None, verbose=False):
        with self._lock:
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)
        time.sleep(self._sleep)
        with self._lock:
            self.in_flight -= 1
        return [], []


class ArpScanParallelTests(unittest.TestCase):
    """Подэтап 2.1: параллельная обработка ARP-чанков (R17)."""

    def test_merges_dedupes_and_sorts_sequential(self):
        replies = [
            _FakeReceived("192.168.0.10", "bb:bb:bb:bb:bb:bb"),
            _FakeReceived("192.168.0.10", "aa:aa:aa:aa:aa:aa"),
            _FakeReceived("192.168.0.10", "aa:aa:aa:aa:aa:aa"),
            _FakeReceived("192.168.0.5", "cc:cc:cc:cc:cc:cc"),
        ]
        calls = []

        def fake_srp(pkt, timeout=None, verbose=False):
            calls.append(list(pkt[ARP].pdst))
            return [(None, r) for r in replies], []

        with mock.patch.object(discovery, "srp", side_effect=fake_srp):
            result = discovery.arp_scan("192.168.0.0/24", chunk_size=64, workers=1)

        # /24 -> 254 хоста, чанк 64 -> 4 чанка.
        self.assertEqual(len(calls), 4)
        self.assertEqual(
            result["192.168.0.10"],
            ["AA:AA:AA:AA:AA:AA", "BB:BB:BB:BB:BB:BB"],
        )
        self.assertEqual(result["192.168.0.5"], ["CC:CC:CC:CC:CC:CC"])
        self.assertEqual(len(result), 2)

    def test_parallel_workers_increase_concurrency(self):
        probe = _ConcurrencyProbe(sleep=0.05)
        with mock.patch.object(discovery, "srp", side_effect=probe):
            discovery.arp_scan("192.168.0.0/24", chunk_size=16, workers=4)
        self.assertGreaterEqual(probe.max_in_flight, 2)

    def test_workers_one_is_sequential(self):
        probe = _ConcurrencyProbe(sleep=0.02)
        with mock.patch.object(discovery, "srp", side_effect=probe):
            discovery.arp_scan("192.168.0.0/24", chunk_size=16, workers=1)
        self.assertEqual(probe.max_in_flight, 1)

    def test_chunk_failure_does_not_abort_scan(self):
        def fake_srp(pkt, timeout=None, verbose=False):
            ips = list(pkt[ARP].pdst)
            if ips and ips[0] == "192.168.0.1":
                raise OSError("socket error")
            return [(None, _FakeReceived(ips[0], "de:ad:be:ef:00:01"))], []

        with mock.patch.object(discovery, "srp", side_effect=fake_srp):
            result = discovery.arp_scan("192.168.0.0/24", chunk_size=64, workers=1)

        # Первый чанк (с .1) упал, остальные обработаны — скан не прван.
        self.assertNotIn("192.168.0.1", result)
        self.assertIn("192.168.0.65", result)


if __name__ == "__main__":
    unittest.main()
