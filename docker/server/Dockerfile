# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# The server image: mmp-server and mmp-admin, plus the MariaDB client and openssl the init step uses. Build from the repository
# root (docker/compose.yaml does): docker build -f docker/server/Dockerfile --build-arg VERSION=0.15.0-alpha.1 .

FROM golang:1.26.11-bookworm AS build
ARG VERSION=0.0.0-dev
WORKDIR /src
COPY mmp-common/go.mod mmp-common/go.sum* mmp-common/
COPY mmp-server/go.mod mmp-server/go.sum mmp-server/
RUN cd mmp-server && go mod download
COPY mmp-common/ mmp-common/
COPY mmp-server/ mmp-server/
RUN cd mmp-server && CGO_ENABLED=0 go build -trimpath -buildvcs=false \
      -ldflags "-buildid= -X mmp/common/version.Product=${VERSION}" -o /out/ ./cmd/mmp-server ./cmd/mmp-admin

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates mariadb-client openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 mmp && useradd --system --uid 10001 --gid mmp --home-dir /var/lib/mmp mmp \
    && install -d -o mmp -g mmp -m 0700 /etc/mmp \
    && install -d -o mmp -g mmp -m 0750 /var/lib/mmp /var/lib/mmp/artifacts
COPY --from=build /out/mmp-server /out/mmp-admin /usr/local/bin/
COPY LICENSE TRADEMARKS.md /usr/share/doc/mmp/
COPY docker/server/entrypoint.sh /usr/local/bin/mmp-entrypoint
USER mmp
WORKDIR /var/lib/mmp
EXPOSE 8444 8445 8446 9443
ENTRYPOINT ["/usr/local/bin/mmp-entrypoint"]
CMD ["serve"]
