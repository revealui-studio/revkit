# Explicit synthetic launcher fixture; no production deployment or credentials.
FROM node:24-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20
RUN apt-get update && apt-get install -y --no-install-recommends python3 util-linux git sudo && rm -rf /var/lib/apt/lists/*
ARG REVEALFLEET_REVVAULT_SHA256
COPY --from=revealfleet-vault-runtime /usr/local/bin/revvault /usr/local/bin/revvault
RUN printf '%s' "$REVEALFLEET_REVVAULT_SHA256" | grep -Eq '^[a-f0-9]{64}$' && \
    printf '%s  /usr/local/bin/revvault\n' "$REVEALFLEET_REVVAULT_SHA256" | sha256sum -c -
WORKDIR /repo
COPY bootstrap.sh ./
COPY shell/bin/rfc.sh shell/bin/rfx.sh shell/bin/rfg.sh shell/bin/revealui-mcp-mint.sh shell/bin/revealui-mcp-smoke.sh ./shell/bin/
COPY shell/lib ./shell/lib/
COPY shell/grok-home/AGENTS.md ./shell/grok-home/AGENTS.md
COPY shell/shellrc.d/50-rfc.sh shell/shellrc.d/53-rfx.sh shell/shellrc.d/55-rfg.sh ./shell/shellrc.d/
COPY tests/agent-runtime-native.py ./tests/
CMD ["/usr/bin/python3", "-I", "-u", "/repo/tests/agent-runtime-native.py"]
