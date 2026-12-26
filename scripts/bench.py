#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Бенчмарк этапа 2: ускорение фаз скана на моках с имитированной задержкой I/O.

Замеряет (без обращения к реальной сети):
  1. ARP /20 — последовательный (workers=1) против параллельного (workers=4);
     риск R17, подэтап 2.1.
  2. Обогащение — прежняя схема «asyncio.run на каждый хост» против батча
     ``enrich_devices`` в одном event loop; риск R8, подэтап 2.2.

Задержка I/O имитируется ``sleep``: у ARP это таймаут чанка, у hostlens —
время identify. Числа фиксируются в отчёте по этапу 2 (UPDATE_PLAN.md).

Запуск:
    .venv/bin/python scripts/bench.py
    .venv/bin/python scripts/bench.py --hosts 500 --arp-latency 0.05
"""

import argparse
import asyncio
import time
from unittest import mock

from ncheck import discovery, enrichment


class _BenchDevice:
    """Результат hostlens с именем и производителем: отключает fallback'и
    reverse DNS и OUI, чтобы бенчмарк не трогал сеть."""

    hostname = "bench"
    friendly_name = ""
    manufacturer = "BenchVendor"
    device_type = ""
    model = ""
    os = ""
    confidence = 0.5


def _make_srp(latency):
    def fake_srp(pkt, timeout=None, verbose=False):
        time.sleep(latency)
        return [], []
    return fake_srp


def bench_arp(subnet, chunk_size, latency, workers):
    with mock.patch.object(discovery, "srp", side_effect=_make_srp(latency)):
        t0 = time.perf_counter()
        discovery.arp_scan(subnet, chunk_size=chunk_size, workers=workers)
        return time.perf_counter() - t0


class _FakeHostLens:
    def __init__(self, latency):
        self._latency = latency

    async def identify(self, ip, *, mode="fast"):
        await asyncio.sleep(self._latency)
        return _BenchDevice()


def bench_enrich_sequential(ips, latency):
    """Прежняя схема: отдельный asyncio.run (и event loop) на каждый хост."""
    async def _one(ip):
        return await _FakeHostLens(latency).identify(ip)

    t0 = time.perf_counter()
    for ip in ips:
        asyncio.run(_one(ip))
    return time.perf_counter() - t0


def bench_enrich_batch(ips, latency, max_concurrent):
    with mock.patch.object(enrichment, "HAS_HOSTLENS", True), \
            mock.patch.object(enrichment, "_HostLens",
                              lambda: _FakeHostLens(latency)):
        t0 = time.perf_counter()
        enrichment.enrich_devices(ips, macs_by_ip={}, mode="fast",
                                  max_concurrent=max_concurrent)
        return time.perf_counter() - t0


def main():
    ap = argparse.ArgumentParser(
        description="Бенчмарк этапа 2 (моки, имитированная задержка I/O).")
    ap.add_argument("--arp-subnet", default="172.30.96.0/20")
    ap.add_argument("--chunk-size", type=int, default=64)
    ap.add_argument("--arp-latency", type=float, default=0.02,
                    help="имитированная задержка srp на чанк, сек")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--hosts", type=int, default=200,
                    help="число хостов для бенчмарка обогащения")
    ap.add_argument("--enrich-latency", type=float, default=0.01)
    ap.add_argument("--enrich-concurrent", type=int, default=32)
    args = ap.parse_args()

    print("=== Бенчмарк этапа 2 (моки, имитированная задержка I/O) ===")
    print("Реальная сеть не используется.\n")

    seq = bench_arp(args.arp_subnet, args.chunk_size, args.arp_latency, 1)
    par = bench_arp(args.arp_subnet, args.chunk_size, args.arp_latency,
                    args.workers)
    print(f"ARP {args.arp_subnet} (chunk={args.chunk_size}, "
          f"задержка={args.arp_latency} с/чанк):")
    print(f"  последовательно (workers=1): {seq:.2f} с")
    print(f"  параллельно  (workers={args.workers}):   {par:.2f} с")
    print(f"  ускорение: {seq / par:.1f}x\n")

    ips = [f"10.0.{i // 250}.{i % 250}" for i in range(args.hosts)]
    seq_e = bench_enrich_sequential(ips, args.enrich_latency)
    batch_e = bench_enrich_batch(ips, args.enrich_latency,
                                 args.enrich_concurrent)
    print(f"Обогащение {args.hosts} хостов "
          f"(задержка={args.enrich_latency} с, concurrent="
          f"{args.enrich_concurrent}):")
    print(f"  прежняя схема (asyncio.run на хост): {seq_e:.2f} с")
    print(f"  батч (один event loop):             {batch_e:.2f} с")
    print(f"  ускорение: {seq_e / batch_e:.1f}x")


if __name__ == "__main__":
    main()
