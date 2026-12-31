FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS base

FROM base AS unpack
ARG TARGETARCH
RUN apk add --no-cache coreutils
ADD dist/edge-node-alpine-${TARGETARCH}.tar.gz /bundle/
WORKDIR /bundle/edge-node-alpine-${TARGETARCH}
RUN sha256sum --strict --quiet -c SHA256SUMS

FROM base
ARG TARGETARCH
RUN apk add --no-cache bash ca-certificates curl libgcc openssl \
    && addgroup -S -g 10002 edge-node \
    && adduser -S -D -H -u 10002 -G edge-node -s /sbin/nologin edge-node \
    && install -d -o edge-node -g edge-node -m 0700 /var/lib/edge-node /var/lib/edge-node/cdn /var/lib/edge-node/proxy
WORKDIR /opt/edge-node/current
COPY --from=unpack /bundle/edge-node-alpine-${TARGETARCH}/edge-node ./edge-node
COPY --from=unpack /bundle/edge-node-alpine-${TARGETARCH}/edge-cdn ./edge-cdn
COPY --from=unpack /bundle/edge-node-alpine-${TARGETARCH}/edge-proxy ./edge-proxy
COPY deploy/docker/edge-node/entrypoint.sh /usr/local/bin/edge-node-entrypoint
RUN chmod 0755 /usr/local/bin/edge-node-entrypoint
USER 10002:10002
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/edge-node-entrypoint"]
