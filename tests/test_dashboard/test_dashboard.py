import subprocess
import unittest
from dashboard.app import convert_utc_to_ist_str, create_app
from storage.db import DatabaseManager
from threat_intel.service import ThreatIntelService
from resolver.pipeline import ResolutionPipeline
import dns.message, dns.rdata, dns.rdataclass, dns.rdatatype, dns.rrset


class MockPipeline(ResolutionPipeline):
    def _forward_upstream(self, query: dns.message.Message) -> dns.message.Message:
        resp = dns.message.make_response(query)
        rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "93.184.216.34")
        resp.answer.append(dns.rrset.from_rdata(query.question[0].name, 300, rdata))
        return resp


class TestDashboardAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.db = DatabaseManager(":memory:")
        self.threat_intel = ThreatIntelService(self.db)
        self.pipeline = MockPipeline(db=self.db, threat_intel=self.threat_intel)
        self.app = create_app(db=self.db, pipeline=self.pipeline, threat_intel=self.threat_intel)
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.db.close()

    def test_index_page(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"DNS Filtering Service", resp.data)

    def test_api_status(self) -> None:
        resp = self.client.get("/api/status")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "healthy")
        self.assertIn("summary", data)
        self.assertEqual(data["summary"]["total_queries"], 0)

    def test_api_queries_empty_and_populated(self) -> None:
        resp = self.client.get("/api/queries")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["total"], 0)
        self.assertEqual(data["logs"], [])

        r_post = self.client.post("/api/resolve", json={"domain": "example.com", "client_ip": "10.0.0.1"})
        self.assertEqual(r_post.status_code, 200)

        resp2 = self.client.get("/api/queries")
        data2 = resp2.get_json()
        self.assertEqual(data2["total"], 1)
        self.assertEqual(len(data2["logs"]), 1)
        self.assertEqual(data2["logs"][0]["qname"], "example.com")
        self.assertEqual(data2["logs"][0]["client_ip"], "10.0.0.1")

    def test_api_model_info(self) -> None:
        resp = self.client.get("/api/model/dga")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["model_name"], "dga_baseline_rf")
        self.assertIn("metadata", data)

    def test_api_allowlist_post(self) -> None:
        resp = self.client.post("/api/allowlist", json={"pattern": "my-domain.com", "reason": "Test allow"})
        self.assertEqual(resp.status_code, 201)
        data = resp.get_json()
        self.assertEqual(data["status"], "created")
        self.assertEqual(data["pattern"], "my-domain.com")

        match = self.db.check_allowlist("my-domain.com")
        self.assertIsNotNone(match)

    def test_api_resolve_malicious_dga(self) -> None:
        resp = self.client.post(
            "/api/resolve",
            json={"domain": "cvyh1po636avyrsxebwbkn7.ddns.net", "client_ip": "192.168.1.88"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["action"], "blocked")
        self.assertEqual(data["reason_code"], "dga_model")
        self.assertEqual(data["answers"], ["0.0.0.0"])

        r_attrib = self.client.get("/api/threats/source-ips")
        self.assertEqual(r_attrib.status_code, 200)
        d_attrib = r_attrib.get_json()
        self.assertEqual(len(d_attrib["source_ips"]), 1)
        self.assertEqual(d_attrib["source_ips"][0]["client_ip"], "192.168.1.88")
        self.assertEqual(d_attrib["source_ips"][0]["blocked"], 1)

    def test_timestamp_ist_conversion(self) -> None:
        self.assertEqual(convert_utc_to_ist_str("2026-10-30 10:50:29"), "30-10-2026, 04:20:29 PM")
        self.assertEqual(convert_utc_to_ist_str("2026-10-30T10:50:29Z"), "30-10-2026, 04:20:29 PM")
        self.assertEqual(convert_utc_to_ist_str("2026-10-30T10:57:59.448Z"), "30-10-2026, 04:27:59 PM")

    def test_dashboard_html_ist_header_and_autorefresh(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"<th>Timestamp (IST)</th>", resp.data)
        self.assertNotIn(b"<th>Timestamp (UTC)</th>", resp.data)
        self.assertIn(b"Asia/Kolkata", resp.data)
        self.assertIn(b"setInterval", resp.data)
        self.assertIn(b"3000", resp.data)

    def test_api_queries_includes_ist_and_preserves_utc(self) -> None:
        self.client.post("/api/resolve", json={"domain": "test-tz.org", "client_ip": "10.0.0.2"})
        resp = self.client.get("/api/queries")
        self.assertEqual(resp.status_code, 200)
        logs = resp.get_json()["logs"]
        self.assertGreaterEqual(len(logs), 1)
        record = logs[0]
        self.assertIn("ts", record)
        self.assertTrue("Z" in record["ts"] or "T" in record["ts"])
        self.assertIn("ts_ist", record)
        self.assertRegex(record["ts_ist"], r"^\d{2}-\d{2}-\d{4}, \d{2}:\d{2}:\d{2} (AM|PM)$")

    def test_javascript_format_ist_via_node(self) -> None:
        js_code = """
        const parts = new Intl.DateTimeFormat("en-IN", {
          timeZone: "Asia/Kolkata",
          day: "2-digit",
          month: "2-digit",
          year: "numeric",
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
          hour12: true,
          hourCycle: "h12"
        }).formatToParts(new Date("2026-10-30T10:50:29Z"));
        const map = {};
        for (const p of parts) map[p.type] = p.value;
        const period = (map.dayPeriod || "PM").toUpperCase().replace(/\\./g, "").trim();
        process.stdout.write(`${map.day}-${map.month}-${map.year}, ${map.hour}:${map.minute}:${map.second} ${period}`);
        """
        proc = subprocess.run(["node", "-e", js_code], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "30-10-2026, 04:20:29 PM")

    def test_api_stats_timeseries(self) -> None:
        self.client.post("/api/resolve", json={"domain": "example.com", "client_ip": "127.0.0.1"})
        resp = self.client.get("/api/stats/timeseries?hours=24")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("buckets", data)
        self.assertEqual(len(data["buckets"]), 24)
        latest_bucket = data["buckets"][-1]
        self.assertIn("hour", latest_bucket)
        self.assertIn("total", latest_bucket)
        self.assertIn("blocked", latest_bucket)
        self.assertGreaterEqual(latest_bucket["total"], 1)

    def test_api_stats_blocks_by_reason(self) -> None:
        self.client.post(
            "/api/resolve",
            json={"domain": "cvyh1po636avyrsxebwbkn7.ddns.net", "client_ip": "127.0.0.1"},
        )
        resp = self.client.get("/api/stats/blocks-by-reason")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("breakdown", data)
        self.assertIn("total_blocked", data)
        self.assertGreaterEqual(data["total_blocked"], 1)
        self.assertGreaterEqual(data["breakdown"]["dga"], 1)

    def test_api_stats_top_domains(self) -> None:
        self.client.post(
            "/api/resolve",
            json={"domain": "cvyh1po636avyrsxebwbkn7.ddns.net", "client_ip": "127.0.0.1"},
        )
        resp = self.client.get("/api/stats/top-domains?limit=5")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("top_domains", data)
        self.assertGreaterEqual(len(data["top_domains"]), 1)
        self.assertEqual(data["top_domains"][0]["domain"], "cvyh1po636avyrsxebwbkn7.ddns.net")
        self.assertGreaterEqual(data["top_domains"][0]["hits"], 1)

    def test_api_stats_top_sources_and_localhost_distinction(self) -> None:
        self.client.post("/api/resolve", json={"domain": "example.com", "client_ip": "127.0.0.1"})
        self.client.post("/api/resolve", json={"domain": "example.com", "client_ip": "192.168.1.150"})

        resp = self.client.get("/api/stats/top-sources")
        self.assertEqual(resp.status_code, 200)
        sources = resp.get_json()["top_sources"]
        self.assertGreaterEqual(len(sources), 2)

        local_src = next(s for s in sources if s["ip"] == "127.0.0.1")
        self.assertIn("Localhost", local_src["hostname"])

        remote_src = next(s for s in sources if s["ip"] == "192.168.1.150")
        self.assertIn("Network Host", remote_src["hostname"])

    def test_api_threats_source_ip_drilldown(self) -> None:
        client_ip = "192.168.1.200"
        self.client.post(
            "/api/resolve",
            json={"domain": "cvyh1po636avyrsxebwbkn7.ddns.net", "client_ip": client_ip},
        )
        resp = self.client.get(f"/api/threats/source-ips/{client_ip}")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["client_ip"], client_ip)
        self.assertIn("metadata", data)
        self.assertFalse(data["metadata"]["is_localhost"])
        self.assertGreaterEqual(data["blocked"], 1)
        self.assertIn("beaconing_timeline", data)
        self.assertIn("malicious_domains", data)
        self.assertGreaterEqual(len(data["malicious_domains"]), 1)
        self.assertEqual(data["malicious_domains"][0]["domain"], "cvyh1po636avyrsxebwbkn7.ddns.net")

    def test_api_indicators_and_stix21_provenance(self) -> None:
        src_urlhaus = self.db.add_feed_source(name="URLhaus", kind="csv")
        src_threatfox = self.db.add_feed_source(name="ThreatFox", kind="csv")

        ind_id = self.db.add_indicator(
            domain="evil-c2-botnet.org",
            source_id=src_urlhaus,
            threat_type="c2",
            confidence=0.95,
            external_id="123456",
            stix_id=f"indicator--{123456:08x}",
        )
        conn = self.db._get_connection()
        with conn:
            conn.execute(
                """
                INSERT INTO indicator_source (indicator_id, source_id, external_id, confidence, added_at)
                VALUES (?, ?, '987654', 0.95, '2026-10-30T10:00:00Z')
                """,
                (ind_id, src_threatfox),
            )

        resp = self.client.get("/api/indicators?query=evil-c2")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertGreaterEqual(data["total"], 1)
        self.assertEqual(data["indicators"][0]["domain_pattern"], "evil-c2-botnet.org")

        resp_detail = self.client.get(f"/api/indicators/{ind_id}")
        self.assertEqual(resp_detail.status_code, 200)
        detail = resp_detail.get_json()
        self.assertEqual(detail["indicator"]["domain_pattern"], "evil-c2-botnet.org")
        self.assertIn("URLhaus", detail["contributing_feeds"])
        self.assertIn("ThreatFox", detail["contributing_feeds"])

        stix = detail["stix_2_1"]
        self.assertEqual(stix["type"], "indicator")
        self.assertEqual(stix["spec_version"], "2.1")
        self.assertIn("evil-c2-botnet.org", stix["pattern"])
        self.assertEqual(stix["confidence"], 95)

    def test_api_allowlist_get_and_post(self) -> None:
        r_post = self.client.post("/api/allowlist", json={"pattern": "internal-cdn.lan", "reason": "Ops"})
        self.assertEqual(r_post.status_code, 201)

        r_get = self.client.get("/api/allowlist")
        self.assertEqual(r_get.status_code, 200)
        data = r_get.get_json()
        self.assertIn("allowlist", data)
        self.assertGreaterEqual(data["total"], 1)
        self.assertTrue(any(e["pattern"] == "internal-cdn.lan" for e in data["allowlist"]))

    def test_api_threats_feeds_history_and_refresh(self) -> None:
        src_id = self.db.add_feed_source(name="URLhaus", kind="csv")
        self.db.record_feed_sync(
            source_id=src_id,
            status="success",
            fetched=42,
            added=42,
            dropped=0,
        )

        resp_h = self.client.get("/api/threats/feeds/history")
        self.assertEqual(resp_h.status_code, 200)
        hist = resp_h.get_json()["history"]
        self.assertGreaterEqual(len(hist), 1)
        self.assertEqual(hist[0]["feed_name"], "URLhaus")
        self.assertEqual(hist[0]["added_count"], 42)

        resp_r = self.client.post("/api/threats/feeds/refresh")
        self.assertEqual(resp_r.status_code, 200)
        self.assertEqual(resp_r.get_json()["status"], "initiated")

    def test_api_queries_export_csv(self) -> None:
        self.client.post("/api/resolve", json={"domain": "export-test.com", "client_ip": "10.0.0.99"})
        resp = self.client.get("/api/queries/export")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["Content-Type"], "text/csv; charset=utf-8")
        self.assertIn("attachment; filename=dns_query_log_", resp.headers["Content-Disposition"])

        csv_text = resp.data.decode("utf-8")
        self.assertIn("Timestamp (IST)", csv_text)
        self.assertIn("Client IP", csv_text)
        self.assertIn("Query Name", csv_text)
        self.assertIn("Action", csv_text)
        self.assertIn("export-test.com", csv_text)
        self.assertIn("10.0.0.99", csv_text)

    def test_api_passive_analysis_endpoints(self) -> None:
        domains = ["cvyh1po636avyrsxebwbkn7.ddns.net", "google.com"]
        resp_post = self.client.post("/api/passive/analyze", json={"domains": domains, "source_name": "Test PCAP"})
        self.assertEqual(resp_post.status_code, 200)
        data_post = resp_post.get_json()
        self.assertIn("run_id", data_post)
        run_id = data_post["run_id"]

        resp_runs = self.client.get("/api/passive/runs")
        self.assertEqual(resp_runs.status_code, 200)
        runs = resp_runs.get_json()["runs"]
        self.assertTrue(any(r["id"] == run_id for r in runs))

        resp_detail = self.client.get(f"/api/passive/runs/{run_id}")
        self.assertEqual(resp_detail.status_code, 200)
        detail = resp_detail.get_json()
        self.assertEqual(detail["run"]["total_queries"], 2)
        self.assertGreaterEqual(len(detail["findings"]), 1)

    def test_dashboard_html_contains_all_presentation_wireframe_screens(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")

        self.assertIn('id="screen-overview"', html)
        self.assertIn('id="screen-queries"', html)
        self.assertIn('id="screen-attribution"', html)
        self.assertIn('id="screen-indicators"', html)
        self.assertIn('id="screen-feeds"', html)
        self.assertIn('id="screen-passive"', html)
        self.assertIn('id="screen-test"', html)

        self.assertIn('id="timeseries-canvas"', html)
        self.assertIn('id="beaconing-canvas"', html)

        self.assertIn("STIX 2.1", html)
        self.assertIn("exportQueriesCSV", html)
