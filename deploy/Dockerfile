# Build from the two verified Linux server archives. Only the build host runs tar.
FROM --platform=$BUILDPLATFORM alpine:3.23 AS unpack
ARG TARGETARCH
COPY ${TARGETARCH}.tar.gz /server.tar.gz
RUN mkdir -p /package /state/varco \
    && chmod 700 /state/varco \
    && tar -xzf /server.tar.gz -C /package --strip-components=1 \
    && test -x /package/varco \
    && test "$(ls /package/clients | wc -l)" -eq 8

FROM alpine:3.23
COPY --from=unpack /package/varco /usr/local/bin/varco
COPY --from=unpack /package/clients/ /usr/local/share/varco/clients/
COPY --from=unpack --chown=10001:10001 /state/ /var/lib/
USER 10001:10001
ENV VARCO_ADMIN_LISTEN=0.0.0.0:8444
EXPOSE 8443 8444
HEALTHCHECK --timeout=5s CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8444/healthz"]
ENTRYPOINT ["/usr/local/bin/varco", "server"]
