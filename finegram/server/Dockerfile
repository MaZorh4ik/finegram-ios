FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates gcc git libc6-dev libssl-dev make zlib1g-dev
WORKDIR /src
RUN git init && git fetch --depth 1 https://github.com/TelegramMessenger/MTProxy.git 96cfd2faeeb6f0c98a79b5d2c5f1dc94fdff3806 \
    && git checkout --detach FETCH_HEAD && make -j2

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl libssl3 zlib1g \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/objs/bin/mtproto-proxy /usr/local/bin/mtproto-proxy
COPY --from=build /src/GPLv2 /src/LGPLv2 /usr/share/doc/mtproxy/
COPY start.sh /usr/local/bin/start-mtproxy
WORKDIR /state
ENTRYPOINT ["/usr/local/bin/start-mtproxy"]
