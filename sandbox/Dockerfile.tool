# The tool container: the thing whose egress is being policed.
#
# Isolation does not come from this image. An image cannot remove its own
# default route; that is a property of the network it is attached to, which
# docker-compose.sandbox.yml sets to `internal: true` (the Compose spelling
# of `docker run --network=internal`): no NAT, no route out, and the only
# reachable peer is the egress proxy. What the image does is point every
# HTTP(S) client at that proxy, so tools that honour the standard proxy
# variables have exactly one way out and it is the judged one:
#
#   HTTP_PROXY / HTTPS_PROXY (+ lowercase)  http://proxy:3128
#
# `proxy` is the Compose service name of the egress proxy, resolvable only
# on the shared internal network. A tool that ignores the proxy variables
# and connects directly gets no route and fails closed at the socket.
#
# Build standalone:
#   docker build -f sandbox/Dockerfile.tool -t arniko-sandbox-tool:local sandbox/

# Pinned like the product image (./Dockerfile), overridable for a newer base.
ARG NODE_IMAGE=node:22.20.0-alpine3.21
FROM ${NODE_IMAGE}

# curl for the proof in verify-scope.sh (and for tools under test that speak
# HTTP); ca-certificates so HTTPS through the CONNECT tunnel verifies.
RUN apk add --no-cache ca-certificates curl

# The proxy variables. Both cases: curl honours lowercase `https_proxy` and
# ignores uppercase `HTTPS_PROXY`, most other clients honour the pair.
# NO_PROXY keeps loopback local; the proxy is the only remote destination.
ENV HTTP_PROXY=http://proxy:3128 \
    HTTPS_PROXY=http://proxy:3128 \
    http_proxy=http://proxy:3128 \
    https_proxy=http://proxy:3128 \
    NO_PROXY=localhost,127.0.0.1,::1 \
    no_proxy=localhost,127.0.0.1,::1

RUN mkdir -p /work && chown node:node /work
WORKDIR /work
USER node

# Idle by default: the container's job is to be exec'd into, or to run a
# tooling command supplied by the caller on the internal network.
CMD ["sleep", "infinity"]
