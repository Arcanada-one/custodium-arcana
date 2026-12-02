FROM python:3.12-slim
RUN useradd --system --uid 10001 --home /srv custodium
WORKDIR /srv/app
COPY pyproject.toml README.md LICENSE ./
COPY custodium ./custodium
RUN pip install --no-cache-dir . && rm -rf /root/.cache
USER custodium
ENV CUSTODIUM_REVISION=unknown
EXPOSE 8790
ENTRYPOINT ["custodium"]
CMD ["--help"]
