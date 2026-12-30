FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS base

FROM base AS unpack
ARG TARGETARCH
RUN apk add --no-cache coreutils
ADD dist/edge-api-linux-${TARGETARCH}.tar.gz /bundle/
WORKDIR /bundle/edge-api-linux-${TARGETARCH}
RUN sha256sum --strict --quiet -c SHA256SUMS && ./edge-api serve --help

FROM base
ARG TARGETARCH
RUN apk add --no-cache ca-certificates mariadb-client tzdata \
    && addgroup -S -g 10001 edge-api \
    && adduser -S -D -H -u 10001 -G edge-api -s /sbin/nologin edge-api \
    && install -d -o edge-api -g edge-api -m 0700 /etc/edge-api /etc/edge-migrations /bootstrap \
    && mariadb --version && mariadb-dump --version
WORKDIR /opt/edge-api/current
COPY --from=unpack /bundle/edge-api-linux-${TARGETARCH}/edge-api /usr/local/bin/edge-api
COPY --from=unpack /bundle/edge-api-linux-${TARGETARCH}/portal/ ./portal/
COPY --from=unpack /bundle/edge-api-linux-${TARGETARCH}/console/ ./console/
COPY --from=unpack /bundle/edge-api-linux-${TARGETARCH}/schema.sql ./schema.sql
COPY --from=unpack /bundle/edge-api-linux-${TARGETARCH}/install-node.sh ./install-node.sh
COPY --from=unpack /bundle/edge-api-linux-${TARGETARCH}/install-node-alpine.sh ./install-node-alpine.sh
USER 10001:10001
EXPOSE 8443 9443 8080 8081 7443
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=20s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/edge-api", "ready", "--config", "/etc/edge-api/server.json"]
ENTRYPOINT ["/usr/local/bin/edge-api"]
CMD ["serve", "--config", "/etc/edge-api/server.json"]
