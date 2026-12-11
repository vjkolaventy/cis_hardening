ARG BASE_IMAGE=debian:bookworm-slim
FROM ${BASE_IMAGE}
RUN apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        dialog aide aide-common cracklib-runtime libpam-google-authenticator \
        libpam-pwquality libpwquality-tools openssh-server sudo wamerican && \
    rm -rf /var/lib/apt/lists/*
