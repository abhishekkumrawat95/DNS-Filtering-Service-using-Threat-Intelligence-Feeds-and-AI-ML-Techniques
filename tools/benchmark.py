from __future__ import annotations

import json
import os
import statistics
import sys
import time
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dns.message
import dns.rdatatype

from common.models import QueryLogReasonCode
from detection.dga import DGADetector
from detection.features import feature_vector
from resolver.cache import DNSCache
from resolver.pipeline import ResolutionPipeline
from storage.db import DatabaseManager
from threat_intel.service import ThreatIntelService


def benchmark_ml_inference(n_samples: int = 1000) -> Dict[str, float]:
    detector = DGADetector.with_trained_model()
    test_domains = [
        "cvyh1po636avyrsxebwbkn7.ddns.net",
        "google.com",
        "randomgibberish123456789.biz",
        "wikipedia.org",
        "x83hd91kf82ndp01kd.info",
    ]

    extraction_latencies: List[float] = []
    inference_latencies: List[float] = []

    for i in range(n_samples):
        domain = test_domains[i % len(test_domains)]

        t0 = time.perf_counter()
        feats = feature_vector(domain)
        t1 = time.perf_counter()
        extraction_latencies.append((t1 - t0) * 1000.0)

        t2 = time.perf_counter()
        res = detector.predict(domain)
        t3 = time.perf_counter()
        inference_latencies.append((t3 - t2) * 1000.0)

    return {
        "samples": n_samples,
        "feature_extraction_mean_ms": statistics.mean(extraction_latencies),
        "feature_extraction_p95_ms": sorted(extraction_latencies)[int(n_samples * 0.95)],
        "inference_mean_ms": statistics.mean(inference_latencies),
        "inference_median_ms": statistics.median(inference_latencies),
        "inference_p95_ms": sorted(inference_latencies)[int(n_samples * 0.95)],
        "inference_p99_ms": sorted(inference_latencies)[int(n_samples * 0.99)],
    }


def benchmark_resolution_pipeline(n_queries: int = 500) -> Dict[str, float]:
    db = DatabaseManager(":memory:")
    threat_intel = ThreatIntelService(db)
    dga_detector = DGADetector.with_trained_model()
    cache = DNSCache()

    src_id = db.add_feed_source("bench-feed", "domain_list")
    db.add_indicator("evil-phish.net", source_id=src_id, threat_type="phishing")
    db.add_allowlist_entry("fast-allow.org")

    class FastMockPipeline(ResolutionPipeline):
        def _forward_upstream(self, query: dns.message.Message) -> dns.message.Message:
            resp = dns.message.make_response(query)
            return resp

    pipeline = FastMockPipeline(
        db=db,
        threat_intel=threat_intel,
        dga_detector=dga_detector,
        cache=cache,
    )

    feed_latencies = []
    q_feed = dns.message.make_query("evil-phish.net", dns.rdatatype.A)
    for _ in range(n_queries):
        d = pipeline.resolve(q_feed)
        feed_latencies.append(d.latency_ms)

    dga_latencies = []
    q_dga = dns.message.make_query("cvyh1po636avyrsxebwbkn7.ddns.net", dns.rdatatype.A)
    for _ in range(n_queries):
        d = pipeline.resolve(q_dga)
        dga_latencies.append(d.latency_ms)

    q_cache = dns.message.make_query("cached-domain.com", dns.rdatatype.A)
    pipeline.resolve(q_cache)
    cache_latencies = []
    for _ in range(n_queries):
        d = pipeline.resolve(q_cache)
        cache_latencies.append(d.latency_ms)

    db.close_all()

    return {
        "queries_per_case": n_queries,
        "feed_block_mean_ms": statistics.mean(feed_latencies),
        "feed_block_p95_ms": sorted(feed_latencies)[int(n_queries * 0.95)],
        "dga_block_mean_ms": statistics.mean(dga_latencies),
        "dga_block_p95_ms": sorted(dga_latencies)[int(n_queries * 0.95)],
        "cache_hit_mean_ms": statistics.mean(cache_latencies),
        "cache_hit_p95_ms": sorted(cache_latencies)[int(n_queries * 0.95)],
    }


def main():
    print("Running AI/ML inference benchmark (1,000 samples)...")
    ml_results = benchmark_ml_inference(1000)
    print("Running DNS pipeline benchmark (500 queries per case)...")
    pipe_results = benchmark_resolution_pipeline(500)

    report = {
        "ml_benchmark": ml_results,
        "pipeline_benchmark": pipe_results,
    }
    print("\n=== BENCHMARK RESULTS ===")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
