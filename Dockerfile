FROM python:3.12-slim
WORKDIR /app
RUN groupadd -g 10001 ledger && useradd -u 10001 -g ledger ledger \
    && mkdir -p /data && chown ledger:ledger /data
COPY evidence_ledger ./evidence_ledger
USER ledger
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python", "-m", "evidence_ledger", "--db", "/data/ledger.db"]
CMD ["--help"]
