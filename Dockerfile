FROM python:3.12-slim
RUN useradd --system --uid 10001 --home /srv custodium
WORKDIR /srv/app
COPY pyproject.toml README.md LICENSE ./
COPY custodium ./custodium
COPY deploy/oauth_pairs.json ./oauth_pairs.json
COPY deploy/secrets-map.json ./secrets-map.json
COPY deploy/seed ./seed
COPY deploy/policy ./policy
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
