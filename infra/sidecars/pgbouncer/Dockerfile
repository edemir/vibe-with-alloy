FROM alpine:3.20

RUN apk add --no-cache pgbouncer ca-certificates busybox-extras


COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

USER 65534:65534
EXPOSE 6432 9091

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
