#!/usr/bin/env bash
# Project configuration and lifecycle hooks for checkcert E2E testing.

E2E_PROJECT="checkcert-e2e"
E2E_LABEL="checkcert.e2e=true"
E2E_COMPOSE_REL="test/compose.yaml"
E2E_COMPOSE_PROFILES=("setup")
E2E_WAIT_TIMEOUT="60"

PROJECT_CMD_PKG="./cmd/checkcert"
UNIT_TEST_PKG="./..."
INT_TEST_PKG="./test/..."
INT_BUILD_TAG="integration"
INT_TIMEOUT="10m"
STRESS_TEST_PKG="./test/..."
STRESS_BUILD_TAG="stress"
STRESS_TIMEOUT="4m"
MINIMAL_BUILD_TAG="minimal"

run_minimal_smoke_test() {
    local bin_path="$1"
    "${bin_path}" -version
}

e2e_prepare_stack() {
    local arch bin_path host_bin
    arch="$(e2e_linux_arch)"
    bin_path="${E2E_STATE_DIR}/genpki"
    host_bin="$(e2e_host_path "${bin_path}")"

    echo "=== Building Linux PKI fixture generator (${arch}) ==="
    CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" go build -o "${host_bin}" ./test/fixtures/genpki

    echo "=== Seeding real PKI & nginx TLS endpoints into Docker volume e2e-data ==="
    dkr_compose run --rm --no-deps -T init \
        sh -c 'mkdir -p /e2e/bin && cat > /e2e/bin/genpki && chmod 0755 /e2e/bin/genpki && /e2e/bin/genpki -out /e2e' \
        < "${bin_path}"

    mkdir -p "${E2E_STATE_DIR}/pki"
    dkr_compose run --rm --no-deps -T init tar -cf - --exclude=live -C /e2e/pki . | tar -xf - -C "${E2E_STATE_DIR}/pki"
}

e2e_finalize_stack() {
    local valid_port expiring_port expired_port untrusted_port
    valid_port="$(compose_mapped_port tls 8443)"
    expiring_port="$(compose_mapped_port tls 8444)"
    expired_port="$(compose_mapped_port tls 8445)"
    untrusted_port="$(compose_mapped_port tls 8446)"

    wait_tcp "tls-valid" "${E2E_DOCKER_HOST}" "${valid_port}" 20
    wait_tcp "tls-expiring" "${E2E_DOCKER_HOST}" "${expiring_port}" 20
    wait_tcp "tls-expired" "${E2E_DOCKER_HOST}" "${expired_port}" 20
    wait_tcp "tls-untrusted" "${E2E_DOCKER_HOST}" "${untrusted_port}" 20

    local pki_host_dir
    pki_host_dir="$(e2e_host_path "${E2E_STATE_DIR}/pki")"

    write_stack_env "${E2E_ENV_FILE}" \
        "E2E_LIVE_STACK=1" \
        "E2E_DOCKER_HOST=${E2E_DOCKER_HOST}" \
        "E2E_TLS_VALID_ADDR=${E2E_DOCKER_HOST}:${valid_port}" \
        "E2E_TLS_EXPIRING_ADDR=${E2E_DOCKER_HOST}:${expiring_port}" \
        "E2E_TLS_EXPIRED_ADDR=${E2E_DOCKER_HOST}:${expired_port}" \
        "E2E_TLS_UNTRUSTED_ADDR=${E2E_DOCKER_HOST}:${untrusted_port}" \
        "E2E_PKI_DIR=${pki_host_dir}"

    echo "=== ${E2E_PROJECT} Ready ==="
    echo "  valid=${E2E_TLS_VALID_ADDR} expiring=${E2E_TLS_EXPIRING_ADDR} expired=${E2E_TLS_EXPIRED_ADDR} untrusted=${E2E_TLS_UNTRUSTED_ADDR}"
}
