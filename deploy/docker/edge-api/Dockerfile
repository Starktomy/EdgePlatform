FROM debian:bookworm-slim AS unpack
ARG TARGETARCH
ADD dist/edge-api-linux-${TARGETARCH}.tar.gz /bundle/
WORKDIR /bundle/edge-api-linux-${TARGETARCH}
RUN sha256sum --strict --quiet -c SHA256SUMS && ./edge-api serve --help

FROM debian:bookworm-slim
ARG TARGETARCH
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends -y ca-certificates mariadb-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 edge-api \
    && useradd --system --uid 10001 --gid edge-api --no-create-home --shell /usr/sbin/nologin edge-api \
    && install -d -o edge-api -g edge-api -m 0700 /etc/edge-api
WORKDIR /opt/edge-api/current
COPY --from=unpack /bundle/edge-api-linux-${TARGETARCH}/edge-api /usr/local/bin/edge-api
COPY --from=unpack /bundle/edge-api-linux-${TARGETARCH}/portal/ ./portal/
COPY --from=unpack /bundle/edge-api-linux-${TARGETARCH}/console/ ./console/
COPY --from=unpack /bundle/edge-api-linux-${TARGETARCH}/schema.sql ./schema.sql
USER 10001:10001
EXPOSE 8443 9443 7443
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=20s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/edge-api", "ready", "--config", "/etc/edge-api/server.json"]
ENTRYPOINT ["/usr/local/bin/edge-api"]
CMD ["serve", "--config", "/etc/edge-api/server.json"]
