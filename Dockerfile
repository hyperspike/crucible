# crucible-operator. `make docker-build` compiles it first, outside the
# container, where Go's caches are.
FROM gcr.io/distroless/static:nonroot
ARG TARGETOS TARGETARCH
WORKDIR /
COPY bin/${TARGETOS}-${TARGETARCH}/manager .
USER 65532:65532

ENTRYPOINT ["/manager"]
