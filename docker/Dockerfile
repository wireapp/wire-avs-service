FROM ubuntu:22.04@sha256:076e7bf82319619f28dd0aa9c02ab34b055ad37100395b4f49a2ffba04fb5e11 AS build

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y \
       ca-certificates \
       curl \
       pkg-config \
       make \
       cmake \
       gcc \
       git \
       clang \
       clang-tools \
       libtool \
       autoconf \
       automake \
       protobuf-c-compiler \
       zlib1g-dev \
       libc++-dev \
       libc++abi-dev \
       libreadline-dev \
       libx11-dev \
       libxcomposite-dev \
       libxdamage-dev \
       libxrender-dev \
       libprotobuf-c-dev \
       rsync \
       gettext-base \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

ARG SFT_VERSION=0.0.0-local
RUN make SFT_VERSION="${SFT_VERSION}" \
    && test "$(make --no-print-directory SFT_VERSION="${SFT_VERSION}" version)" = "${SFT_VERSION}"

FROM scratch AS binary
COPY --from=build /src/sftd /sftd

FROM ubuntu:22.04@sha256:076e7bf82319619f28dd0aa9c02ab34b055ad37100395b4f49a2ffba04fb5e11

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl jq dumb-init \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 31337 sftd \
    && useradd --system --uid 31337 --gid sftd --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin sftd

COPY --from=build --chmod=555 /src/sftd /usr/local/bin/sftd

USER 31337:31337

ENTRYPOINT ["/usr/bin/dumb-init", "--", "sftd"]
