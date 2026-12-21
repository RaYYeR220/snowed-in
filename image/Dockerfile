# The patch-bot workload: an OpenClaw gateway that runs entirely inside an
# OpenShell sandbox, with the Snowed In plugin and the fleet-patch-plan skill.
FROM node:24-bookworm-slim
ARG OPENCLAW_VERSION=2026.12.17
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git jq python3 python3-yaml procps coreutils findutils sqlite3 \
    && rm -rf /var/lib/apt/lists/*
RUN npm install -g openclaw@${OPENCLAW_VERSION} --allow-scripts=openclaw && npm cache clean --force
COPY plugin /opt/snowed-in/plugin
RUN cd /opt/snowed-in/plugin && npm install --omit=dev --no-audit --no-fund && npm cache clean --force
COPY skills /opt/snowed-in/skills
COPY image/start.sh /opt/snowed-in/start.sh
COPY image/rendered/openclaw.json /opt/snowed-in/openclaw.json
RUN chmod 0755 /opt/snowed-in/start.sh /opt/snowed-in/skills/*/scripts/* \
    && mkdir -p /sandbox /agent && chown -R 1000:1000 /sandbox /agent
ENV HOME=/sandbox TMPDIR=/tmp SQLITE_TMPDIR=/tmp
USER 1000:1000
WORKDIR /sandbox
CMD ["/opt/snowed-in/start.sh"]
