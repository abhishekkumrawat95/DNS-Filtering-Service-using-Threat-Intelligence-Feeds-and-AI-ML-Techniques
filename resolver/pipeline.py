from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Optional

import dns.message
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from common.domain import extract_registered_domain, is_known_trusted_domain, normalize_domain
from common.models import (
    DetectionStatus,
    QueryLogReasonCode,
    QueryLogRecord,
    ThreatLookupAction,
)
from detection.dga import DGADetector
from detection.tunnel import TunnelDetector
from resolver.cache import DNSCache
from storage.db import DatabaseManager, get_db
from threat_intel.service import ThreatIntelService

logger = logging.getLogger(__name__)


@dataclass
class ResolutionDecision:
    response: dns.message.Message
    action: str
    reason_code: str
    qname: str
    qtype: str
    client_ip: str
    latency_ms: float
    matched_indicator_id: Optional[int] = None
    model_name: Optional[str] = None
    model_score: Optional[float] = None
    upstream_rcode: Optional[str] = None
    transport: str = "udp"


class ResolutionPipeline:

    def __init__(
        self,
        db: Optional[DatabaseManager] = None,
        threat_intel: Optional[ThreatIntelService] = None,
        dga_detector: Optional[DGADetector] = None,
        tunnel_detector: Optional[TunnelDetector] = None,
        cache: Optional[DNSCache] = None,
        upstream_ip: str = "8.8.8.8",
        upstream_port: int = 53,
        upstream_timeout_s: float = 2.0,
        sinkhole_ipv4: str = "0.0.0.0",
        sinkhole_ipv6: str = "::",
    ) -> None:
        self.db = db if db is not None else get_db()
        self.threat_intel = threat_intel if threat_intel is not None else ThreatIntelService(self.db)
        self.dga_detector = (
            dga_detector if dga_detector is not None else DGADetector.with_trained_model()
        )
        self.tunnel_detector = (
            tunnel_detector if tunnel_detector is not None else TunnelDetector.with_telemetry_tracker()
        )
        self.cache = cache if cache is not None else DNSCache()
        self.upstream_ip = upstream_ip
        self.upstream_port = upstream_port
        self.upstream_timeout_s = upstream_timeout_s
        self.sinkhole_ipv4 = sinkhole_ipv4
        self.sinkhole_ipv6 = sinkhole_ipv6

    def _make_sinkhole_response(
        self, query: dns.message.Message, qtype: int
    ) -> dns.message.Message:
        resp = dns.message.make_response(query)
        qname = query.question[0].name
        if qtype == dns.rdatatype.A:
            rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, self.sinkhole_ipv4)
            rr = dns.rrset.from_rdata(qname, 60, rdata)
            resp.answer.append(rr)
        elif qtype == dns.rdatatype.AAAA:
            rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.AAAA, self.sinkhole_ipv6)
            rr = dns.rrset.from_rdata(qname, 60, rdata)
            resp.answer.append(rr)
        else:
            resp.set_rcode(dns.rcode.NXDOMAIN)
        return resp

    def _forward_upstream(self, query: dns.message.Message) -> dns.message.Message:
        return dns.query.udp(
            query,
            where=self.upstream_ip,
            port=self.upstream_port,
            timeout=self.upstream_timeout_s,
        )

    def resolve(
        self,
        query: dns.message.Message,
        client_ip: str = "127.0.0.1",
        transport: str = "udp",
    ) -> ResolutionDecision:
        start_time = time.perf_counter()

        if not query.question:
            resp = dns.message.make_response(query)
            resp.set_rcode(dns.rcode.FORMERR)
            latency = (time.perf_counter() - start_time) * 1000.0
            return ResolutionDecision(
                response=resp,
                action="blocked",
                reason_code=QueryLogReasonCode.POLICY.value,
                qname="",
                qtype="UNKNOWN",
                client_ip=client_ip,
                latency_ms=latency,
                transport=transport,
            )

        q = query.question[0]
        if hasattr(q.name, "to_text"):
            raw_qname = q.name.to_text(omit_final_dot=True)
        else:
            raw_qname = str(q.name).strip().rstrip(".")
        qtype_num = q.rdtype
        qtype_str = dns.rdatatype.to_text(qtype_num)

        try:
            norm_domain = normalize_domain(raw_qname, allow_underscore=True)
        except (ValueError, TypeError) as exc:
            logger.warning(f"Malformed domain received: {raw_qname!r} ({exc})")
            resp = dns.message.make_response(query)
            resp.set_rcode(dns.rcode.FORMERR)
            latency = (time.perf_counter() - start_time) * 1000.0
            decision = ResolutionDecision(
                response=resp,
                action="blocked",
                reason_code=QueryLogReasonCode.POLICY.value,
                qname="malformed.invalid",
                qtype=qtype_str,
                client_ip=client_ip,
                latency_ms=latency,
                upstream_rcode="FORMERR",
                transport=transport,
            )
            self._log_decision(decision)
            return decision

        if norm_domain in ("healthcheck.local", "health.local", "resolver.local"):
            resp = dns.message.make_response(query)
            if qtype_num == dns.rdatatype.A:
                rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "127.0.0.1")
                resp.answer.append(dns.rrset.from_rdata(q.name, 60, rdata))
            latency = (time.perf_counter() - start_time) * 1000.0
            return ResolutionDecision(
                response=resp,
                action="allowed",
                reason_code=QueryLogReasonCode.POLICY.value,
                qname=norm_domain,
                qtype=qtype_str,
                client_ip=client_ip,
                latency_ms=latency,
                upstream_rcode="NOERROR",
                transport=transport,
            )

        cached_resp = self.cache.get(norm_domain, qtype_num)
        if cached_resp is not None:
            resp = dns.message.from_wire(cached_resp.to_wire())
            resp.id = query.id
            latency = (time.perf_counter() - start_time) * 1000.0
            decision = ResolutionDecision(
                response=resp,
                action="allowed",
                reason_code=QueryLogReasonCode.CACHE_HIT.value,
                qname=norm_domain,
                qtype=qtype_str,
                client_ip=client_ip,
                latency_ms=latency,
                upstream_rcode=dns.rcode.to_text(resp.rcode()),
                transport=transport,
            )
            self._log_decision(decision)
            return decision

        allow_match = self.db.check_allowlist(norm_domain)
        if not allow_match:
            apex_dom = extract_registered_domain(norm_domain, allow_underscore=True)
            if apex_dom != norm_domain:
                allow_match = self.db.check_allowlist(apex_dom)
        if not allow_match and is_known_trusted_domain(norm_domain):
            allow_match = {
                "pattern": norm_domain,
                "match_type": "trusted_platform",
                "reason": "Known trusted infrastructure",
            }

        if allow_match:
            try:
                upstream_resp = self._forward_upstream(query)
                self.cache.put(norm_domain, qtype_num, upstream_resp)
                latency = (time.perf_counter() - start_time) * 1000.0
                decision = ResolutionDecision(
                    response=upstream_resp,
                    action="allowed",
                    reason_code=QueryLogReasonCode.ALLOWLIST.value,
                    qname=norm_domain,
                    qtype=qtype_str,
                    client_ip=client_ip,
                    latency_ms=latency,
                    upstream_rcode=dns.rcode.to_text(upstream_resp.rcode()),
                    transport=transport,
                )
            except Exception as exc:
                logger.error(f"Upstream forward error for allowlisted domain {norm_domain}: {exc}")
                resp = dns.message.make_response(query)
                resp.set_rcode(dns.rcode.SERVFAIL)
                latency = (time.perf_counter() - start_time) * 1000.0
                decision = ResolutionDecision(
                    response=resp,
                    action="allowed",
                    reason_code=QueryLogReasonCode.ALLOWLIST.value,
                    qname=norm_domain,
                    qtype=qtype_str,
                    client_ip=client_ip,
                    latency_ms=latency,
                    upstream_rcode="SERVFAIL",
                    transport=transport,
                )
            self._log_decision(decision)
            return decision

        threat_res = self.threat_intel.lookup(norm_domain)
        if threat_res.action == ThreatLookupAction.BLOCKED:
            sink_resp = self._make_sinkhole_response(query, qtype_num)
            latency = (time.perf_counter() - start_time) * 1000.0
            decision = ResolutionDecision(
                response=sink_resp,
                action="blocked",
                reason_code=QueryLogReasonCode.FEED_MATCH.value,
                qname=norm_domain,
                qtype=qtype_str,
                client_ip=client_ip,
                latency_ms=latency,
                matched_indicator_id=threat_res.indicator_id,
                upstream_rcode=dns.rcode.to_text(sink_resp.rcode()),
                transport=transport,
            )
            self._log_decision(decision)
            return decision

        if not is_known_trusted_domain(norm_domain):
            ml_res = self.dga_detector.predict(norm_domain)
            if ml_res.is_malicious:
                sink_resp = self._make_sinkhole_response(query, qtype_num)
                latency = (time.perf_counter() - start_time) * 1000.0
                decision = ResolutionDecision(
                    response=sink_resp,
                    action="blocked",
                    reason_code=QueryLogReasonCode.DGA_MODEL.value,
                    qname=norm_domain,
                    qtype=qtype_str,
                    client_ip=client_ip,
                    latency_ms=latency,
                    model_name=ml_res.model_name,
                    model_score=ml_res.score,
                    upstream_rcode=dns.rcode.to_text(sink_resp.rcode()),
                    transport=transport,
                )
                self._log_decision(decision)
                return decision

        try:
            tunnel_res = self.tunnel_detector.predict(
                norm_domain, client_ip=client_ip, qtype=qtype_str
            )
            if tunnel_res.is_malicious:
                sink_resp = self._make_sinkhole_response(query, qtype_num)
                latency = (time.perf_counter() - start_time) * 1000.0
                decision = ResolutionDecision(
                    response=sink_resp,
                    action="blocked",
                    reason_code=QueryLogReasonCode.TUNNEL_MODEL.value,
                    qname=norm_domain,
                    qtype=qtype_str,
                    client_ip=client_ip,
                    latency_ms=latency,
                    model_name=tunnel_res.model_name,
                    model_score=tunnel_res.score,
                    upstream_rcode=dns.rcode.to_text(sink_resp.rcode()),
                    transport=transport,
                )
                self._log_decision(decision)
                return decision
        except Exception as exc:
            logger.error(f"Tunnel detection raised exception on {norm_domain}: {exc}")

        try:
            upstream_resp = self._forward_upstream(query)
            if upstream_resp.rcode() == dns.rcode.NOERROR:
                self.cache.put(norm_domain, qtype_num, upstream_resp)
            latency = (time.perf_counter() - start_time) * 1000.0
            decision = ResolutionDecision(
                response=upstream_resp,
                action="allowed",
                reason_code=QueryLogReasonCode.UPSTREAM.value,
                qname=norm_domain,
                qtype=qtype_str,
                client_ip=client_ip,
                latency_ms=latency,
                upstream_rcode=dns.rcode.to_text(upstream_resp.rcode()),
                transport=transport,
            )
        except Exception as exc:
            logger.warning(f"Upstream forward timed out or failed for {norm_domain}: {exc}")
            resp = dns.message.make_response(query)
            resp.set_rcode(dns.rcode.SERVFAIL)
            latency = (time.perf_counter() - start_time) * 1000.0
            decision = ResolutionDecision(
                response=resp,
                action="allowed",
                reason_code=QueryLogReasonCode.UPSTREAM.value,
                qname=norm_domain,
                qtype=qtype_str,
                client_ip=client_ip,
                latency_ms=latency,
                upstream_rcode="SERVFAIL",
                transport=transport,
            )

        self._log_decision(decision)
        return decision

    def _log_decision(self, decision: ResolutionDecision) -> None:
        try:
            rec = QueryLogRecord(
                qname=decision.qname,
                action=decision.action,
                reason_code=decision.reason_code,
                client_ip=decision.client_ip,
                qtype=decision.qtype,
                transport=decision.transport,
                matched_indicator_id=decision.matched_indicator_id,
                model_name=decision.model_name,
                model_score=decision.model_score,
                latency_ms=decision.latency_ms,
                upstream_rcode=decision.upstream_rcode,
            )
            self.db.log_query(rec)
        except ValueError as ve:
            try:
                rec = QueryLogRecord(
                    qname="malformed.invalid",
                    action=decision.action,
                    reason_code=decision.reason_code,
                    client_ip=decision.client_ip,
                    qtype=decision.qtype,
                    transport=decision.transport,
                    matched_indicator_id=decision.matched_indicator_id,
                    model_name=decision.model_name,
                    model_score=decision.model_score,
                    latency_ms=decision.latency_ms,
                    upstream_rcode=decision.upstream_rcode or "FORMERR",
                )
                self.db.log_query(rec)
            except Exception as fallback_exc:
                logger.error(f"Failed to log fallback query decision to database: {fallback_exc}", exc_info=True)
        except Exception as exc:
            logger.error(f"Failed to log query decision to database: {exc}", exc_info=True)
