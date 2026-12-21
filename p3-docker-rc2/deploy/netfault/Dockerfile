# p3-netfault:local — sidecar fault injector used ONLY from the host via Docker CLI.
#
# It is never deployed as a service and never receives docker.sock. It runs in
# another *p3docker* container's network namespace:
#
#   docker run --rm --network container:p3docker-node-1 --cap-add NET_ADMIN \
#       p3-netfault:local tc qdisc add dev eth0 root netem delay 300ms 80ms distribution normal
#
# Because it shares the target's network namespace, tc qdiscs and iptables
# rules written by this container affect only that target container. Nothing
# on the host (routes, firewall, qdiscs) is modified.
FROM alpine:3.20

# iproute2 -> tc / ip ; iptables -> OUTPUT/INPUT filters ; curl+iputils -> probing.
RUN apk add --no-cache iproute2 iptables curl bash iputils \
    && adduser -D -u 10001 netfault

# Keep the default root entrypoint: tc/iptables require CAP_NET_ADMIN. The
# capability is granted only on the ad-hoc `docker run --cap-add NET_ADMIN`
# invocation, never via container privileges persisted in an image/service.
ENTRYPOINT ["/bin/sh", "-c"]
CMD ["exec sh"]
