FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --chmod=0755 snx-manager /usr/local/bin/snx-manager
ENTRYPOINT ["/usr/local/bin/snx-manager"]
CMD ["server"]
