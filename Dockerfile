FROM ubuntu:22.04
ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y \
       curl \
       pkg-config \
       make \
       cmake \
       gcc \
       gdb \
       git \       
       clang \
       clang-tools \
       dumb-init \
       rsync \
       gettext-base \
       libtool \
       cargo \
       protobuf-c-compiler \
       zlib1g-dev \
       libc++-dev \
       libc++abi-dev \
       libssl-dev \
       libreadline-dev \
       libx11-dev \
       libxcomposite-dev \
       libxdamage-dev \
       libxrender-dev \
       libprotobuf-c-dev \
    && apt-get clean


WORKDIR /build/sftd
ENV HOME=/build/sftd

RUN curl https://sh.rustup.rs -sSf | sh -s -- -y
RUN /build/sftd/.cargo/bin/rustup install 1.71.1
RUN /build/sftd/.cargo/bin/rustup default 1.71.1-x86_64-unknown-linux-gnu

# Needed to workaround JENKINS-38438
RUN chown -R 1015:1015 /build/sftd/.cargo

ENV PATH="/build/sftd/.cargo/bin:${PATH}"

#RUN make -C /build/sftd RELEASE=1 EXTRA_CFLAGS="" 

