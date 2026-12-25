# build-image.sh puts the programs next to this file.
ARG BASE=docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
FROM ${BASE}
# agentd asks the btrfs command whether the pool has quota groups.
RUN apk add --no-cache btrfs-progs
COPY agentd aos aos-guest aos-gw-worker aos-unpack /usr/local/bin/
ENTRYPOINT ["agentd"]
