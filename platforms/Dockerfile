# The image of a webhook for any of the supported platforms, as CI checks it. It holds a binary
# that was built before, so there is nothing to compile or to emulate here. The build context is the
# directory with the binary, named `webhook`.
#
# A binary that needs glibc, as on riscv64 and s390x, takes `--build-arg LIBC=glibc`.
# Pinned by digest so updates are proposed by Renovate.
ARG LIBC=musl
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS musl
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS glibc

FROM ${LIBC}
COPY --chmod=0755 webhook /webhook
# Numeric, so Kubernetes can check runAsNonRoot. 65532 is the nonroot user of distroless.
USER 65532:65532
ENTRYPOINT ["/webhook"]
