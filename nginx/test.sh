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
	eval "./configure $options $sanitizers --add-dynamic-module=/src/nginx --add-dynamic-module=/src/nginx/test/neighbor"
}

# compile makes a file in a copy of the configured nginx.
compile() { # file destination, then arguments for make
	copy=$(mktemp -d /build/nginx-XXXXXX)
	cp -r /build/nginx/. "$copy"
	cd "$copy"
	file=objs/$1
	destination=$2
	shift 2
	make -f objs/Makefile "$file" "$@"
	mv "$file" "$destination"
}

# variant compiles the module. nginx/config has set both names, but a definition
# from the command line wins.
variant() { # name program version
	compile ngx_http_web_bot_auth_module.so "/build/$1.so" \
		CC="cc -DNGX_HTTP_WBA_PROGRAM='\"$2\"' -DNGX_HTTP_WBA_VERSION='\"$3\"'"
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
	quiet neighbor compile ngx_http_wba_neighbor_module.so /build/neighbor.so & jobs="$jobs $!"
	if [ -n "$sanitizers" ]; then
		quiet nginx compile nginx /usr/sbin/nginx -j "$(nproc)" & jobs="$jobs $!"
	fi
	all $jobs
}

programs() {
	go build -ldflags '-X main.version=test' -o /build/aegis-verifier ./cmd/aegis-verifier
	# In a test binary the package main has its full name.
	go test -c -tags nginx -ldflags '-X github.com/0x686921/aegis/cmd/aegis-verifier.version=test' \
		-o /build/ ./cmd/aegis-verifier ./nginx/test
	go vet -tags nginx ./nginx/...
}

sanitizers=
case ${SANITIZE:-} in
'') ;;
1)
	# nginx's own code breaks the two rules that are left out. Without
	# NGX_DEBUG_PALLOC its pools hide a read or write past an allocation.
	flags='-fsanitize=address,undefined -fno-sanitize=nonnull-attribute,alignment -fno-sanitize-recover=undefined'
	sanitizers="--with-cc-opt='$flags -fno-omit-frame-pointer -DNGX_DEBUG_PALLOC=1' --with-ld-opt='$flags'"
	# nginx does not free everything before it ends, and a module has some names
	# that nginx has too.
	export ASAN_OPTIONS=detect_leaks=0:detect_odr_violation=0:detect_stack_use_after_return=1
	export UBSAN_OPTIONS=print_stacktrace=1
	;;
*)
	echo "$0: SANITIZE is \"$SANITIZE\", it must be 1 or empty" >&2
	exit 1
	;;
esac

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
