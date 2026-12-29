# A real TLS lab: generate a self-signed certificate, serve it over HTTPS, then fetch and audit it.
# Self-contained; uses the cryptography library already required by certaudit.
FROM python:3.13-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .

COPY lab/make_cert.py lab/server.py /lab/
COPY lab/run_lab.sh /usr/local/bin/run_lab.sh
RUN chmod +x /usr/local/bin/run_lab.sh

WORKDIR /work
CMD ["/usr/local/bin/run_lab.sh"]
