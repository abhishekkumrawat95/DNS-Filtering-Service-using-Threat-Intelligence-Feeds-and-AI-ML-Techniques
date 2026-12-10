FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DNS_HOST=0.0.0.0 \
    DNS_PORT=5354 \
    WEB_HOST=0.0.0.0 \
    WEB_PORT=8080 \
    UPSTREAM_DNS=8.8.8.8 \
    DNS_DB_PATH=/data/dns_filtering.db \
    RETENTION_DAYS=30

WORKDIR /app

RUN groupadd --gid 10001 dnsfilter && \
    useradd --uid 10001 --gid dnsfilter --shell /bin/false --no-create-home dnsfilter && \
    mkdir -p /data && \
    chown -R dnsfilter:dnsfilter /data /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=dnsfilter:dnsfilter common/ ./common/
COPY --chown=dnsfilter:dnsfilter dashboard/ ./dashboard/
COPY --chown=dnsfilter:dnsfilter detection/ ./detection/
COPY --chown=dnsfilter:dnsfilter resolver/ ./resolver/
COPY --chown=dnsfilter:dnsfilter storage/ ./storage/
COPY --chown=dnsfilter:dnsfilter threat_intel/ ./threat_intel/
COPY --chown=dnsfilter:dnsfilter service.py .

USER dnsfilter

EXPOSE 5354/udp
EXPOSE 8080/tcp

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; resp = urllib.request.urlopen('http://127.0.0.1:8080/api/status', timeout=3); exit(0 if resp.getcode() == 200 else 1)" || exit 1

CMD ["python", "service.py", "--dns-host", "0.0.0.0", "--dns-port", "5354", "--web-host", "0.0.0.0", "--web-port", "8080", "--db", "/data/dns_filtering.db"]
