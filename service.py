from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
import time

from dashboard.app import create_app
from detection.dga import DGADetector
from resolver.cache import DNSCache
from resolver.pipeline import ResolutionPipeline
from resolver.server import DNSServer
from storage.db import DatabaseManager, get_db
from threat_intel.service import ThreatIntelService

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
)
logger = logging.getLogger("service")

DEMO_FEED_MALWARE = """
# Community Threat Feed Sample (Phishing & C2)
cvyh1po636avyrsxebwbkn7.ddns.net
phishing-bank-login.xyz
secure-update-verify.top
c2-beacon-malware.cc
payload-delivery-cdn.ru
ransomware-payment-portal.onion.ly
cryptolocker-seed.biz
"""


def seed_demo_data(db: DatabaseManager, threat_intel: ThreatIntelService) -> None:
    logger.info("Seeding demonstration threat feeds and allowlist entries...")
    trusted_seeds = [
        ("google.com", "Authoritative search & Google services"),
        ("googleapis.com", "Google APIs, fonts, and developer resources"),
        ("googletagmanager.com", "Google Tag Manager"),
        ("google-analytics.com", "Google Analytics metrics"),
        ("gstatic.com", "Google static content CDN"),
        ("chatgpt.com", "OpenAI ChatGPT application"),
        ("openai.com", "OpenAI APIs and portals"),
        ("cloudflare.com", "Cloudflare CDN and DNS infrastructure"),
        ("github.com", "GitHub developer platform"),
        ("microsoft.com", "Microsoft platform and Windows updates"),
        ("apple.com", "Apple platform and CDN"),
        ("svvv.edu.in", "Institute primary domain"),
    ]
    for dom, reason in trusted_seeds:
        try:
            db.add_allowlist_entry(dom, match_type="suffix", reason=reason)
        except Exception:
            pass

    src_id = db.add_feed_source(
        name="community-c2-phishing",
        kind="domain_list",
        licence_note="Open academic / research threat indicators",
        enabled=1,
    )
    fetched, added = threat_intel.ingest_content(
        source_id=src_id,
        kind="domain_list",
        content=DEMO_FEED_MALWARE,
        default_threat_type="c2_malware",
        default_confidence=0.95,
    )
    logger.info(f"Seeded {added} threat indicators from demonstration feed (ID: {src_id})")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="DNS Filtering Service using Threat Intelligence Feeds and AI/ML Techniques"
    )
    parser.add_argument("--dns-host", default=os.getenv("DNS_HOST", "127.0.0.1"), help="UDP DNS bind host")
    parser.add_argument("--dns-port", type=int, default=int(os.getenv("DNS_PORT", 5354)), help="UDP DNS bind port")
    parser.add_argument("--web-host", default=os.getenv("WEB_HOST", "127.0.0.1"), help="Web dashboard bind host")
    parser.add_argument("--web-port", type=int, default=int(os.getenv("WEB_PORT", 8080)), help="Web dashboard bind port")
    parser.add_argument("--upstream", default=os.getenv("UPSTREAM_DNS", "8.8.8.8"), help="Upstream DNS forwarder IP")
    parser.add_argument("--db", default=os.getenv("DNS_DB_PATH", "dns_filtering.db"), help="SQLite database path")
    parser.add_argument("--mode", choices=["all", "dns", "web"], default="all", help="Service execution mode")
    parser.add_argument("--seed", action="store_true", default=True, help="Seed demonstration feeds and allowlist")
    parser.add_argument("--retention-days", type=int, default=int(os.getenv("RETENTION_DAYS", 30)), help="Query log retention policy in days (default 30)")
    parser.add_argument("--purge-logs", action="store_true", help="Execute query log retention purge and exit")
    parser.add_argument("--dry-run", action="store_true", help="Perform query log retention purge in dry-run mode")
    args = parser.parse_args()

    db = DatabaseManager(args.db)

    if args.purge_logs:
        logger.info(f"Executing query log retention purge (retention_days={args.retention_days}, dry_run={args.dry_run})...")
        res = db.purge_query_log(retention_days=args.retention_days, dry_run=args.dry_run)
        logger.info(
            f"Purge result: eligible={res['eligible_count']}, deleted={res['deleted_count']}, "
            f"cutoff={res['cutoff_ts']}, batches={res['batches_executed']}, dry_run={res['dry_run']}"
        )
        db.close_all()
        sys.exit(0)

    logger.info("Initializing DNS Filtering Service subsystems...")

    try:
        startup_purge = db.purge_query_log(retention_days=args.retention_days, dry_run=False)
        if startup_purge["deleted_count"] > 0:
            logger.info(f"Startup retention check: pruned {startup_purge['deleted_count']} query logs older than {args.retention_days} days.")
    except Exception as exc:
        logger.warning(f"Startup query log retention purge failed: {exc}")

    threat_intel = ThreatIntelService(db)

    if args.seed:
        summary = db.get_system_summary()
        if summary.get("active_indicators", 0) == 0:
            seed_demo_data(db, threat_intel)

    logger.info("Loading AI/ML DGA baseline model...")
    dga_detector = DGADetector.with_trained_model()
    logger.info(f"Loaded DGA model: {dga_detector.model_name} (version: {dga_detector.model_version})")

    cache = DNSCache(max_entries=10000, default_ttl_s=300)
    pipeline = ResolutionPipeline(
        db=db,
        threat_intel=threat_intel,
        dga_detector=dga_detector,
        cache=cache,
        upstream_ip=args.upstream,
    )

    stop_event = threading.Event()
    dns_server: Optional[DNSServer] = None

    if args.mode in ("all", "dns"):
        dns_server = DNSServer(host=args.dns_host, port=args.dns_port, pipeline=pipeline)
        dns_server.start(block=False)
        logger.info(f"[+] DNS Resolver running on UDP {args.dns_host}:{args.dns_port} -> Upstream: {args.upstream}")

    if args.mode in ("all", "web"):
        app = create_app(db=db, pipeline=pipeline, threat_intel=threat_intel)
        logger.info(f"[+] Monitoring Dashboard running at http://{args.web_host}:{args.web_port}")
        logger.info(f"[+] DoH (RFC 8484) endpoint available at http://{args.web_host}:{args.web_port}/dns-query")

        def run_web():
            app.run(host=args.web_host, port=args.web_port, debug=False, use_reloader=False)

        web_thread = threading.Thread(target=run_web, name="WebDashboardThread", daemon=True)
        web_thread.start()

    def retention_worker():
        while not stop_event.wait(86400):
            try:
                r = db.purge_query_log(retention_days=args.retention_days)
                if r["deleted_count"] > 0:
                    logger.info(f"Periodic retention pruned {r['deleted_count']} query logs older than {args.retention_days} days.")
            except Exception as exc:
                logger.error(f"Periodic query log retention purge error: {exc}")

    retention_thread = threading.Thread(target=retention_worker, name="LogRetentionWorker", daemon=True)
    retention_thread.start()

    logger.info("Service initialized successfully. Press Ctrl+C to terminate.")

    def handle_sigint(signum, frame):
        logger.info("Termination signal received. Shutting down gracefully...")
        stop_event.set()
        if dns_server:
            dns_server.stop()
        db.close_all()
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_sigint)
    signal.signal(signal.SIGTERM, handle_sigint)

    try:
        while not stop_event.is_set():
            time.sleep(0.5)
    except KeyboardInterrupt:
        handle_sigint(None, None)


if __name__ == "__main__":
    main()
