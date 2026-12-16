# Official Node.js slim Debian image (OpenJS Foundation / Docker Official Image).
# signal-cli native Linux binary is explicitly requested by the user and verified by SHA-256.
FROM docker.io/library/node:22-bookworm-slim

ARG SIGNAL_CLI_VERSION=0.14.11
ARG SIGNAL_CLI_SHA256=ec27e647a24fc308fa538bdedc5e47bb3029d4736993f3a067e5ffa3b834310a

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libstdc++6 zlib1g \
    && curl -fsSL "https://github.com/AsamK/signal-cli/releases/download/v${SIGNAL_CLI_VERSION}/signal-cli-${SIGNAL_CLI_VERSION}-Linux-native.tar.gz" \
       -o /tmp/signal-cli.tar.gz \
    && echo "${SIGNAL_CLI_SHA256}  /tmp/signal-cli.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/signal-cli.tar.gz -C /usr/local/bin \
    && chmod 0755 /usr/local/bin/signal-cli \
    && rm -f /tmp/signal-cli.tar.gz \
    && apt-get purge -y --auto-remove curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /app /var/lib/signal-cli \
    && chown -R 1000:1000 /app /var/lib/signal-cli

WORKDIR /app
COPY --chown=1000:1000 package.json crypto.js signal.js discord.js index.js ./

USER 1000:1000
ENV NODE_ENV=production \
    SIGNAL_CLI_CONFIG_DIR=/var/lib/signal-cli \
    HEALTH_PORT=8080

CMD ["node", "index.js"]
