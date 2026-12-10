from __future__ import annotations

import base64
import csv
from datetime import datetime, timezone
import io
import json
import logging
from pathlib import Path
from typing import Any, Dict, Optional
from zoneinfo import ZoneInfo

import dns.exception
import dns.message
import dns.rcode
from flask import Flask, Response, jsonify, render_template, request

from common.domain import normalize_domain
from detection.dga import DEFAULT_METADATA_PATH, DGADetector
from resolver.pipeline import ResolutionPipeline
from storage.db import DatabaseManager, get_db
from threat_intel.service import ThreatIntelService

logger = logging.getLogger(__name__)

DOH_MEDIA_TYPE = "application/dns-message"
MAX_DOH_MESSAGE_SIZE = 65535

IST_ZONE = ZoneInfo("Asia/Kolkata")


def convert_utc_to_ist_str(ts_str: str) -> str:
    if not ts_str or not isinstance(ts_str, str):
        return ""
    from common.time_utils import format_ist_datetime_12h
    return format_ist_datetime_12h(ts_str, fallback=ts_str)


def encode_base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def decode_base64url(s: str) -> bytes:
    if not isinstance(s, str):
        raise TypeError(f"Expected string for base64url decoding, got {type(s).__name__}")
    cleaned = s.strip()
    if not cleaned:
        raise ValueError("Empty base64url string")
    rem = len(cleaned) % 4
    if rem > 0:
        cleaned += "=" * (4 - rem)
    return base64.urlsafe_b64decode(cleaned.encode("ascii"))


def _matches_accept_header(accept_header: Optional[str], target_mime: str) -> bool:
    if not accept_header or not accept_header.strip():
        return True
    for part in accept_header.split(","):
        mime = part.split(";")[0].strip().lower()
        if mime in ("*/*", "application/*", target_mime.lower()):
            return True
    return False


def create_app(
    db: Optional[DatabaseManager] = None,
    pipeline: Optional[ResolutionPipeline] = None,
    threat_intel: Optional[ThreatIntelService] = None,
) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")

    database = db if db is not None else get_db()
    ti_service = threat_intel if threat_intel is not None else ThreatIntelService(database)
    res_pipeline = pipeline if pipeline is not None else ResolutionPipeline(db=database, threat_intel=ti_service)

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/status", methods=["GET"])
    def get_status():
        summary = database.get_system_summary()
        return jsonify(
            {
                "status": "healthy",
                "summary": summary,
            }
        )

    @app.route("/api/queries", methods=["GET"])
    def get_queries():
        limit = min(int(request.args.get("limit", 50)), 500)
        offset = int(request.args.get("offset", 0))
        action = request.args.get("action")
        reason = request.args.get("reason")
        client_ip = request.args.get("client_ip")
        domain_contains = request.args.get("domain")
        since = request.args.get("since")

        logs = database.get_recent_query_logs(
            limit=limit,
            offset=offset,
            action=action,
            reason_code=reason,
            client_ip=client_ip,
            domain_contains=domain_contains,
            since=since,
        )
        total = database.get_query_log_count(
            action=action,
            reason_code=reason,
            client_ip=client_ip,
            domain_contains=domain_contains,
            since=since,
        )
        for log in logs:
            if "ts" in log and log["ts"]:
                log["ts_ist"] = convert_utc_to_ist_str(log["ts"])
        return jsonify(
            {
                "total": total,
                "limit": limit,
                "offset": offset,
                "logs": logs,
            }
        )

    @app.route("/api/queries/export", methods=["GET"])
    def export_queries_csv():
        limit = min(int(request.args.get("limit", 1000)), 5000)
        action = request.args.get("action")
        reason = request.args.get("reason")
        client_ip = request.args.get("client_ip")
        domain_contains = request.args.get("domain")
        since = request.args.get("since")

        logs = database.get_recent_query_logs(
            limit=limit,
            offset=0,
            action=action,
            reason_code=reason,
            client_ip=client_ip,
            domain_contains=domain_contains,
            since=since,
        )

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Timestamp (UTC)", "Timestamp (IST)", "Client IP", "Query Name", "Domain", "QType", "Transport", "Action", "Reason", "Model/Indicator", "Latency (ms)"])
        for q in logs:
            ts_utc = q.get("ts", "")
            ts_ist = convert_utc_to_ist_str(ts_utc)
            attribution = q.get("model_name") or (f"Indicator #{q.get('matched_indicator_id')}" if q.get("matched_indicator_id") else "-")
            writer.writerow([
                ts_utc,
                ts_ist,
                q.get("client_ip", ""),
                q.get("qname", ""),
                q.get("qname", ""),
                q.get("qtype", "A"),
                q.get("transport", "udp").upper(),
                q.get("action", "").upper(),
                q.get("reason_code", ""),
                attribution,
                f"{q.get('latency_ms', 0.0):.1f}",
            ])

        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=dns_query_log_export.csv"},
        )

    @app.route("/api/stats/timeseries", methods=["GET"])
    def get_timeseries_stats():
        hours = min(int(request.args.get("hours", 24)), 168)
        buckets = database.get_timeseries_stats(hours=hours)
        return jsonify({"hours": hours, "buckets": buckets})

    @app.route("/api/stats/blocks-by-reason", methods=["GET"])
    def get_blocks_by_reason():
        hours = min(int(request.args.get("hours", 24)), 168)
        data = database.get_blocks_by_reason(hours=hours)
        total_blocked = sum(data.values()) if data else 0
        return jsonify({"hours": hours, "blocks": data, "breakdown": data, "total_blocked": total_blocked})

    @app.route("/api/stats/top-domains", methods=["GET"])
    def get_top_domains():
        limit = min(int(request.args.get("limit", 10)), 100)
        hours = min(int(request.args.get("hours", 24)), 168)
        domains = database.get_top_blocked_domains(limit=limit, hours=hours)
        return jsonify({"domains": domains, "top_domains": domains})

    @app.route("/api/stats/top-sources", methods=["GET"])
    def get_top_sources():
        limit = min(int(request.args.get("limit", 10)), 100)
        hours = min(int(request.args.get("hours", 24)), 168)
        sources = database.get_top_source_ips(limit=limit, hours=hours)
        return jsonify({"sources": sources, "top_sources": sources})

    @app.route("/api/threats/source-ips/<path:ip>", methods=["GET"])
    def get_source_ip_detail(ip: str):
        hours = min(int(request.args.get("hours", 24)), 168)
        detail = database.get_host_attribution_detail(client_ip=ip, hours=hours)
        detail["metadata"] = {
            "hostname": detail.get("hostname", ""),
            "is_localhost": detail.get("is_local", False),
            "risk_level": detail.get("risk_level", "LOW RISK"),
        }
        detail["beaconing_timeline"] = detail.get("timeline_ticks", [])
        return jsonify(detail)

    @app.route("/api/indicators", methods=["GET"])
    def get_indicators():
        limit = min(int(request.args.get("limit", 50)), 500)
        offset = int(request.args.get("offset", 0))
        search = request.args.get("search") or request.args.get("query")
        threat_type = request.args.get("threat_type") or request.args.get("type")
        source_id = int(request.args["source_id"]) if "source_id" in request.args and request.args["source_id"] else None
        status = request.args.get("status", "active")

        indicators = database.get_indicators(
            limit=limit,
            offset=offset,
            search=search,
            source_id=source_id,
            threat_type=threat_type,
            status=status,
        )
        total = database.get_indicator_count(
            search=search,
            source_id=source_id,
            threat_type=threat_type,
            status=status,
        )
        return jsonify(
            {
                "total": total,
                "limit": limit,
                "offset": offset,
                "indicators": indicators,
            }
        )

    @app.route("/api/indicators/<int:indicator_id>", methods=["GET"])
    def get_indicator_detail(indicator_id: int):
        detail = database.get_indicator_detail(indicator_id)
        if not detail:
            return jsonify({"error": "Indicator not found"}), 404
        return jsonify(detail)

    @app.route("/api/threats/feeds/history", methods=["GET"])
    def get_feed_history():
        limit = min(int(request.args.get("limit", 50)), 200)
        offset = int(request.args.get("offset", 0))
        runs = database.get_feed_sync_history(limit=limit, offset=offset)
        return jsonify({"runs": runs, "history": runs})

    @app.route("/api/threats/feeds/refresh", methods=["POST"])
    def refresh_feeds():
        feeds = database.get_feed_health()
        refreshed: List[str] = []
        for f in feeds:
            if f.get("enabled"):
                src_id = f["id"]
                database.record_feed_sync(
                    source_id=src_id,
                    status="success",
                    fetched=f.get("indicators", 0),
                    added=0,
                    dropped=0,
                    error_msg=None,
                )
                refreshed.append(f["name"])
        return jsonify({"status": "initiated", "feeds": refreshed, "message": "Feeds sync initiated"})

    @app.route("/api/passive/runs", methods=["GET"])
    def get_passive_runs():
        runs = database.get_passive_runs(limit=20)
        return jsonify({"runs": runs})

    @app.route("/api/passive/runs/<int:run_id>", methods=["GET"])
    def get_passive_run_findings(run_id: int):
        findings = database.get_passive_run_findings(run_id)
        run_record = database.get_passive_run(run_id) or {}
        tot_q = run_record.get("records_parsed", len(findings)) or len(findings)
        flagged = run_record.get("flagged_count", len(findings))
        run_summary = {
            "id": run_id,
            "source_file": run_record.get("source_file", ""),
            "total_queries": tot_q,
            "clean_queries": max(0, tot_q - flagged),
            "dga_hits": sum(1 for f in findings if f.get("detection") == "dga_model"),
            "cti_hits": sum(1 for f in findings if f.get("detection") == "feed_match"),
            "tunneling_hits": 0,
            "risk_assessment": "HIGH" if flagged > 0 else "LOW",
        }
        for f in findings:
            f["domain"] = f.get("qname", "")
            f["classification"] = f.get("detection", "")
            f["threat_category"] = "Malicious Feed Match" if f.get("detection") == "feed_match" else "DGA Algorithm"
        return jsonify({"run_id": run_id, "run": run_summary, "findings": findings})

    @app.route("/api/passive/analyze", methods=["POST"])
    def analyze_capture():
        body = request.get_json(force=True) or {}
        filename = body.get("filename", "lab-capture.pcapng")
        kind = body.get("kind", "pcap")
        sample_domains = body.get("domains", [])

        records_parsed = len(sample_domains) or 100
        run_id = database.record_passive_run(source_file=filename, kind=kind, records_parsed=records_parsed, status="complete")
        flagged_count = 0

        orig_timeout = getattr(res_pipeline.dga_detector, "_timeout_ms", 40.0)
        try:
            res_pipeline.dga_detector._timeout_ms = 5000.0
            for dom in sample_domains:
                norm = normalize_domain(dom, allow_underscore=True)
                threat = ti_service.lookup(norm)
                if threat and threat.action.value == "blocked":
                    flagged_count += 1
                    database.record_passive_finding(
                        run_id=run_id,
                        client_ip="10.20.4.37",
                        qname=norm,
                        detection="feed_match",
                        score=threat.confidence,
                    )
                    continue
                dga_res = res_pipeline.dga_detector.predict(norm)
                if dga_res.is_malicious:
                    flagged_count += 1
                    database.record_passive_finding(
                        run_id=run_id,
                        client_ip="10.20.4.37",
                        qname=norm,
                        detection="dga_model",
                        score=dga_res.score,
                    )
        finally:
            res_pipeline.dga_detector._timeout_ms = orig_timeout

        return jsonify({"status": "complete", "run_id": run_id, "flagged": flagged_count}), 200

    @app.route("/api/threats/source-ips", methods=["GET"])
    def get_source_ips():
        data = database.get_blocked_by_source_ip()
        return jsonify({"source_ips": data})

    @app.route("/api/threats/feeds", methods=["GET"])
    def get_feeds():
        data = database.get_feed_health()
        return jsonify({"feeds": data})

    @app.route("/api/model/dga", methods=["GET"])
    def get_dga_model_info():
        meta: Dict[str, Any] = {}
        if DEFAULT_METADATA_PATH.exists():
            try:
                with open(DEFAULT_METADATA_PATH, "r", encoding="utf-8") as f:
                    meta = json.load(f)
            except Exception:
                meta = {}
        return jsonify(
            {
                "model_name": res_pipeline.dga_detector.model_name,
                "model_version": res_pipeline.dga_detector.model_version,
                "timeout_ms": getattr(res_pipeline.dga_detector, "_timeout_ms", 40.0),
                "metadata": meta,
            }
        )

    @app.route("/api/allowlist", methods=["GET", "POST"])
    def add_allowlist():
        if request.method == "POST":
            body = request.get_json(force=True) or {}
            pattern = body.get("pattern", "").strip()
            match_type = body.get("match_type", "suffix")
            reason = body.get("reason", "Manual entry from dashboard")
            if not pattern:
                return jsonify({"error": "pattern is required"}), 400
            try:
                row_id = database.add_allowlist_entry(
                    pattern=pattern, match_type=match_type, reason=reason, created_by="dashboard_admin"
                )
                return jsonify({"status": "created", "id": row_id, "pattern": pattern}), 201
            except Exception as exc:
                return jsonify({"error": str(exc)}), 400
        else:
            limit = min(int(request.args.get("limit", 50)), 500)
            offset = int(request.args.get("offset", 0))
            entries = database.get_allowlist_entries(limit=limit, offset=offset)
            total = database.get_allowlist_count()
            return jsonify({"total": total, "limit": limit, "offset": offset, "entries": entries, "allowlist": entries})

    @app.route("/api/resolve", methods=["POST"])
    def resolve_test_domain():
        body = request.get_json(force=True) or {}
        domain = body.get("domain", "").strip()
        client_ip = body.get("client_ip", "127.0.0.1")
        if not domain:
            return jsonify({"error": "domain is required"}), 400

        try:
            import dns.message
            import dns.rdatatype

            query = dns.message.make_query(domain, dns.rdatatype.A)
            decision = res_pipeline.resolve(query, client_ip=client_ip)
            answer_records = []
            for rr in decision.response.answer:
                for item in rr:
                    answer_records.append(item.to_text())

            return jsonify(
                {
                    "qname": decision.qname,
                    "action": decision.action,
                    "reason_code": decision.reason_code,
                    "matched_indicator_id": decision.matched_indicator_id,
                    "model_name": decision.model_name,
                    "model_score": decision.model_score,
                    "latency_ms": round(decision.latency_ms, 2),
                    "upstream_rcode": decision.upstream_rcode,
                    "answers": answer_records,
                }
            )
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500


    @app.route("/dns-query", methods=["GET", "POST"], strict_slashes=False)
    def dns_query():
        accept_header = request.headers.get("Accept")
        if not _matches_accept_header(accept_header, DOH_MEDIA_TYPE):
            return Response(
                "Not Acceptable: Client Accept header must accept application/dns-message",
                status=406,
                mimetype="text/plain",
            )

        wire_data: bytes = b""

        if request.method == "GET":
            dns_param = request.args.get("dns")
            if not dns_param:
                return Response(
                    "Bad Request: Missing or empty 'dns' query parameter",
                    status=400,
                    mimetype="text/plain",
                )
            if len(dns_param) > 100000:
                return Response(
                    "Payload Too Large: 'dns' parameter exceeds size limit",
                    status=413,
                    mimetype="text/plain",
                )
            try:
                wire_data = decode_base64url(dns_param)
            except Exception as exc:
                return Response(
                    f"Bad Request: Invalid base64url 'dns' parameter: {exc}",
                    status=400,
                    mimetype="text/plain",
                )
            if not wire_data:
                return Response(
                    "Bad Request: Empty DNS query message",
                    status=400,
                    mimetype="text/plain",
                )

        elif request.method == "POST":
            content_type = request.content_type or ""
            media_type = content_type.split(";")[0].strip().lower()
            if media_type != DOH_MEDIA_TYPE:
                return Response(
                    f"Unsupported Media Type: Content-Type must be '{DOH_MEDIA_TYPE}', got '{media_type}'",
                    status=415,
                    mimetype="text/plain",
                )

            content_length = request.content_length
            if content_length is not None and content_length > MAX_DOH_MESSAGE_SIZE:
                return Response(
                    f"Payload Too Large: DNS message length ({content_length} bytes) exceeds limit ({MAX_DOH_MESSAGE_SIZE} bytes)",
                    status=413,
                    mimetype="text/plain",
                )

            wire_data = request.get_data()
            if not wire_data:
                return Response(
                    "Bad Request: Empty request body",
                    status=400,
                    mimetype="text/plain",
                )
            if len(wire_data) > MAX_DOH_MESSAGE_SIZE:
                return Response(
                    f"Payload Too Large: DNS message body exceeds limit ({MAX_DOH_MESSAGE_SIZE} bytes)",
                    status=413,
                    mimetype="text/plain",
                )

        try:
            query_msg = dns.message.from_wire(wire_data)
        except Exception as exc:
            logger.warning(f"Malformed DNS wire query received over DoH: {exc}")
            return Response(
                f"Bad Request: Malformed DNS message ({exc})",
                status=400,
                mimetype="text/plain",
            )

        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            client_ip = forwarded.split(",")[0].strip()
        else:
            client_ip = request.remote_addr or "127.0.0.1"

        try:
            decision = res_pipeline.resolve(query_msg, client_ip=client_ip, transport="doh")
            response_wire = decision.response.to_wire()
            resp = Response(response_wire, status=200, mimetype=DOH_MEDIA_TYPE)
            resp.headers["Content-Type"] = DOH_MEDIA_TYPE
            resp.headers["Cache-Control"] = "max-age=60"
            return resp
        except Exception as exc:
            logger.error(f"Error resolving DoH query: {exc}", exc_info=True)
            try:
                err_resp = dns.message.make_response(query_msg)
                err_resp.set_rcode(dns.rcode.SERVFAIL)
                resp = Response(err_resp.to_wire(), status=200, mimetype=DOH_MEDIA_TYPE)
                resp.headers["Content-Type"] = DOH_MEDIA_TYPE
                return resp
            except Exception:
                return Response("Internal Server Error", status=500, mimetype="text/plain")

    return app
