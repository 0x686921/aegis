#!/bin/sh
# Builds the program and the module and runs the tests in nginx/test. It is the
# entry point of the image, and its arguments go to go test.

set -eu

# script writes a program that runs a Go test binary as something else than the
# tests.
script() { # file variable binary
	printf '#!/bin/sh\n%s=program exec %s\n' "$2" "$3" > "$1"
	chmod +x "$1"
}

configure() {
	# The options of the nginx in the image, or it refuses the module.
	options=$(nginx -V 2>&1 | sed -n 's/^configure arguments: //p')
	cd /build/nginx
	export AEGIS_VERIFIER_PATH=/build/aegis-verifier AEGIS_VERSION=test
	eval "./configure $options --add-dynamic-module=/src/nginx"
}

# variant compiles the module in a copy of the configured nginx. nginx/config
# has set both names, but a definition from the command line wins.
variant() { # name program version
	cp -r /build/nginx "/build/nginx-$1"
	cd "/build/nginx-$1"
	make -f objs/Makefile modules \
		CC="cc -DNGX_HTTP_WBA_PROGRAM='\"$2\"' -DNGX_HTTP_WBA_VERSION='\"$3\"'"
	mv objs/ngx_http_web_bot_auth_module.so "/build/$1.so"
}

# quiet shows what a function printed only when it fails. The function runs in
# the background because set -e does nothing on the left of ||.
quiet() { # name function
	log=/build/$1.log
	shift
	"$@" > "$log" 2>&1 &
	wait $! || {
		cat "$log"
		return 1
	}
}

# all waits for the background jobs with these process ids.
all() {
	for job; do wait "$job"; done
}

module() {
	quiet configure configure
	quiet shipped variant shipped /build/aegis-verifier test & jobs=$!
	quiet hooked variant hooked /build/hooked test & jobs="$jobs $!"
	quiet fake variant fake /build/fake test & jobs="$jobs $!"
	quiet other variant other /build/aegis-verifier other & jobs="$jobs $!"
	quiet missing variant missing /build/missing test & jobs="$jobs $!"
	all $jobs
}

programs() {
	go build -ldflags '-X main.version=test' -o /build/aegis-verifier ./cmd/aegis-verifier
	# In a test binary the package main has its full name.
	go test -c -tags nginx -ldflags '-X github.com/0x686921/aegis/cmd/aegis-verifier.version=test' \
		-o /build/ ./cmd/aegis-verifier ./nginx/test
	go vet -tags nginx ./nginx/...
}

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=test \
	-keyout /build/key.pem -out /build/cert.pem 2> /dev/null
# Some tests run nginx as an ordinary user, who has to read the key.
chmod 644 /build/key.pem
# A second group for the user of the workers, which the program has to get too.
echo 'aegis-test:x:4242:nginx' >> /etc/group
script /build/hooked AEGIS_VERIFIER_TEST_RUN_AS /build/aegis-verifier.test
# The shell reads which signals nginx left ignored, before Go changes them.
script /build/fake 'AEGIS_NGINX_TEST_SIGNALS=$(grep SigIgn /proc/$$/status) AEGIS_NGINX_TEST_RUN_AS' /build/test.test

module & jobs=$!
programs & jobs="$jobs $!"
all $jobs

# The cache of test results does not notice another module.
exec go test -count=1 -tags nginx ./nginx/... "$@"
