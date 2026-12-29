# Deterministic container recipe for reproducing guest/guest.elf and guest/image_id.txt
# Provided for reproducible container builds; not executed locally during packaging.
# Build command:
#   docker build --output type=local,dest=./repro_out .
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl build-essential pkg-config libssl-dev && \
    rm -rf /var/lib/apt/lists/*

# Install pinned standard host Rust toolchain for the packer/verifier with SHA-256 check on rustup-init.sh
ARG RUSTUP_INIT_SHA256="ebecdaf415e016c8f33721c5f8fddcd6bfb50e35a571113ff581baa9de4283a1"
RUN curl --proto '=https' --tlsv1.2 -fSL -o /tmp/rustup-init.sh https://sh.rustup.rs && \
    echo "${RUSTUP_INIT_SHA256}  /tmp/rustup-init.sh" | sha256sum -c - && \
    sh /tmp/rustup-init.sh -y --default-toolchain 1.99.1 --profile minimal && \
    rm -f /tmp/rustup-init.sh
ENV PATH="/root/.cargo/bin:${PATH}"

# Install pinned RISC Zero RV32IM Rust toolchain r0.1.97.0 with SHA-256 check
ARG R0_TARBALL_URL="https://github.com/risc0/rust/releases/download/r0.1.97.0/rust-toolchain-x86_64-unknown-linux-gnu.tar.gz"
ARG R0_TARBALL_SHA256="100b597d605b706bec94e1d32bfaaf5851df8d75173f986d4b56a3e90916be53"
RUN mkdir -p /opt/rust-r0 && \
    curl -fSL -o /tmp/rust-r0.tar.gz "${R0_TARBALL_URL}" && \
    echo "${R0_TARBALL_SHA256}  /tmp/rust-r0.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/rust-r0.tar.gz -C /opt/rust-r0 && \
    rm -f /tmp/rust-r0.tar.gz

WORKDIR /workspace
COPY guest/Cargo.toml guest/Cargo.lock /workspace/guest/
COPY guest/src /workspace/guest/src
COPY verifier/Cargo.toml verifier/Cargo.lock /workspace/verifier/
COPY verifier/src /workspace/verifier/src
COPY build_guest.sh /workspace/build_guest.sh
RUN chmod +x /workspace/build_guest.sh

ENV RISC0_RUST_ROOT=/opt/rust-r0
RUN mkdir -p /out && /workspace/build_guest.sh /out/guest.elf /out/image_id.txt

FROM scratch AS export
COPY --from=builder /out/guest.elf /guest.elf
COPY --from=builder /out/image_id.txt /image_id.txt
