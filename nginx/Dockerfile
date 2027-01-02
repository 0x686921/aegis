# The image in which the module is built and tested. Run both commands from the
# root of the repository.
#
#   docker build -t aegis-nginx-test nginx
#   docker run --rm --cap-add SYS_PTRACE -v "$PWD":/src:ro -v aegis-nginx-cache:/cache aegis-nginx-test
#
# Arguments after the image's name go to go test. SYS_PTRACE lets the tests read
# /proc of processes that run as another user. With -e SANITIZE=1 before the
# image's name, nginx and the module are built with AddressSanitizer and
# UndefinedBehaviorSanitizer, and the same tests run.

ARG NGINX_VERSION=1.30.9

FROM golang:1.27 AS go

FROM nginx:${NGINX_VERSION}

# Another NGINX_VERSION needs its own NGINX_SHA256.
ARG NGINX_VERSION
ARG NGINX_SHA256=ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039

RUN apt-get update \
	&& apt-get install -y --no-install-recommends gcc libc6-dev libpcre2-dev libssl-dev make openssl zlib1g-dev \
	&& rm -r /var/lib/apt/lists/*

RUN curl -fsSo /nginx.tar.gz "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
	&& echo "${NGINX_SHA256}  /nginx.tar.gz" | sha256sum -c \
	&& mkdir -p /build/nginx \
	&& tar -xzf /nginx.tar.gz -C /build/nginx --strip-components=1 \
	&& rm /nginx.tar.gz

COPY --from=go /usr/local/go /usr/local/go

# Without -buildvcs=false a build fails where git cannot read the checkout, as
# in a container that has only the worktree.
ENV PATH=/usr/local/go/bin:$PATH \
	GOFLAGS=-buildvcs=false \
	GOTOOLCHAIN=local \
	GOCACHE=/cache/build \
	GOMODCACHE=/cache/mod \
	QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=true

WORKDIR /src
ENTRYPOINT ["/src/nginx/test.sh"]
