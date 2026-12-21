# P3 Docker RC — PostgreSQL 16 primary/standby image (single-host local RC only).
# One image, two roles selected at runtime by P3_ROLE=primary|standby.
# Credentials are NEVER baked into the image: POSTGRES_PASSWORD,
# P3_REPL_PASSWORD and P3_PRIMARY_HOST are provided by compose/.env.
FROM postgres:16

LABEL org.opencontainers.image.title="p3-postgres" \
      org.opencontainers.image.description="P3 Docker RC PostgreSQL 16 streaming-replication primary/standby (local single-host RC)" \
      org.opencontainers.image.version="local"

# bash is present in postgres:16 (Debian); curl is only used by diagnostics,
# not required for startup or health.
COPY pg-entrypoint.sh /usr/local/bin/pg-entrypoint.sh
COPY pg-healthcheck-primary.sh /usr/local/bin/pg-healthcheck-primary.sh
COPY pg-healthcheck-standby.sh /usr/local/bin/pg-healthcheck-standby.sh
COPY promote-standby.sh /usr/local/bin/pg-promote-standby.sh
COPY pg_hba.conf /etc/postgresql/p3/pg_hba.conf
COPY init/10-replication.sh /docker-entrypoint-initdb.d/10-replication.sh
COPY init/001_init.sql /docker-entrypoint-initdb.d/20-p3-schema.sql

RUN chmod 0755 /usr/local/bin/pg-entrypoint.sh \
        /usr/local/bin/pg-healthcheck-primary.sh \
        /usr/local/bin/pg-healthcheck-standby.sh \
        /usr/local/bin/pg-promote-standby.sh \
        /docker-entrypoint-initdb.d/10-replication.sh \
    && chmod 0644 /etc/postgresql/p3/pg_hba.conf \
        /docker-entrypoint-initdb.d/20-p3-schema.sql \
    && chown root:root /etc/postgresql/p3/pg_hba.conf

# The official postgres:16 entrypoint (docker-entrypoint.sh) is kept and invoked
# by pg-entrypoint.sh for primary init / postgres execution.
ENTRYPOINT ["/usr/local/bin/pg-entrypoint.sh"]
CMD ["postgres"]
