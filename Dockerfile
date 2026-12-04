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
    && apt-get clean


WORKDIR /build/sftd
ENV HOME=/build/sftd

#RUN make -C /build/sftd RELEASE=1 EXTRA_CFLAGS="" 

