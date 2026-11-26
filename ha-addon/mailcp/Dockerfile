ARG BUILD_FROM
FROM ${BUILD_FROM}
ARG BUILD_ARCH
# Set in build.yaml, and kept equal to `version` in config.yaml (the CI checks it).
ARG MAILCP_VERSION
# The static (musl) program of the release of this version, checked against the SHA256SUMS published with it.
RUN apk add --no-cache tzdata curl jq tailscale \
 && case "${BUILD_ARCH}" in \
      amd64) SHORT=linux-x64 ;; \
      aarch64) SHORT=linux-arm64 ;; \
      *) echo "unsupported architecture ${BUILD_ARCH}" >&2; exit 1 ;; \
    esac \
 && base="https://github.com/WilliamFriconneau/mailcp/releases/download/v${MAILCP_VERSION}" \
 && cd /tmp && curl -fsSLO "${base}/SHA256SUMS" && curl -fsSLO "${base}/mailcp-${SHORT}" \
 && grep " mailcp-${SHORT}\$" SHA256SUMS | sha256sum -c - \
 && install -m 0755 "mailcp-${SHORT}" /usr/bin/mailcp \
 && rm -f /tmp/*
COPY run.sh /run.sh
RUN chmod a+x /run.sh
CMD [ "/run.sh" ]
