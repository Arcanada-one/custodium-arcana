FROM python:3.12-slim
RUN useradd --system --uid 10001 --home /srv custodium
WORKDIR /srv/app
COPY pyproject.toml README.md LICENSE ./
COPY custodium ./custodium
# Tenant-specific overlays (oauth_pairs.json, secrets-map.json, seed/, policy/)
# are mounted read-only at runtime from the private host overlay (/config/overlay)
# and verified fail-closed against the image-baked SHA-256 manifest (DEVIL #13865 R1).
COPY deploy/ADMITTED-OVERLAY.json ./ADMITTED-OVERLAY.json
COPY --chmod=0755 deploy/entrypoint.sh ./entrypoint.sh
RUN pip install --no-cache-dir . && rm -rf /root/.cache
# The catalog volume is initialised from this directory, so the service account owns it on first use.
RUN mkdir -p /data && chown custodium:custodium /data
USER custodium
# The deploy broker passes the commit it checked out; /health reports it as the served revision.
ARG BUILD_SHA=unknown
ENV CUSTODIUM_REVISION=$BUILD_SHA
EXPOSE 8790
ENTRYPOINT ["/srv/app/entrypoint.sh"]
CMD ["--help"]
