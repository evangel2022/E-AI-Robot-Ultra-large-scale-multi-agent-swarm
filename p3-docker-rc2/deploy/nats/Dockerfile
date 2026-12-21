# P3 Docker RC NATS JetStream node image (Alpine + NATS Server 2.15.4 linux-amd64).
FROM alpine:3.20
RUN apk add --no-cache ca-certificates \
 && addgroup -S -g 10002 nats \
 && adduser -S -D -H -u 10002 -G nats nats \
 && mkdir -p /data /etc/nats \
 && chown -R 10002:10002 /data /etc/nats
COPY nats-server /usr/local/bin/nats-server
COPY nats-1.conf nats-2.conf nats-3.conf /etc/nats/
RUN chmod 0755 /usr/local/bin/nats-server && chown -R 10002:10002 /data /etc/nats
USER 10002:10002
EXPOSE 4222 6222 8222
ENTRYPOINT ["/usr/local/bin/nats-server"]
