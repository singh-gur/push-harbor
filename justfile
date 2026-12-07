# Pushharbor development tasks. Run `just` to list them.

wasm_target := "wasm32-unknown-unknown"
secrets := justfile_directory() + "/target/conformance-secrets.txt"

# Runs wasm32-wasip1 test/example binaries under Node (V8, same engine as Workers)
export CARGO_TARGET_WASM32_WASIP1_RUNNER := "node --no-warnings " + justfile_directory() + "/scripts/wasi-run.mjs"

# List available tasks
default:
    @just --list

# Format all code
fmt:
    cargo fmt --all

# Check formatting and run clippy with warnings as errors
lint:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy -p pushharbor-worker --target {{wasm_target}} -- -D warnings
    python3 scripts/check-logging.py

# Dependency audit: advisories, licenses, sources (needs cargo-deny)
audit:
    cargo deny check

# Run all tests
test:
    cargo test --workspace

# Build core + worker for wasm32 (installs the target if missing)
build-wasm:
    rustup target add {{wasm_target}}
    cargo build -p pushharbor-core -p pushharbor-worker --target {{wasm_target}}

# Run core tests compiled to wasm under Node (needs node >= 20)
test-wasm:
    rustup target add wasm32-wasip1
    cargo test -p pushharbor-core --target wasm32-wasip1

# Time vapid::verify natively and as wasm under Node
bench-vapid:
    cargo run -q --release -p pushharbor-core --example vapid_bench
    rustup target add wasm32-wasip1
    cargo run -q --release -p pushharbor-core --example vapid_bench --target wasm32-wasip1

# Conformance suite against a running relay configured per crates/conformance docs; optional log check
conformance relay_url log="":
    rm -f {{secrets}}
    CONFORMANCE_SECRETS={{secrets}} RELAY_URL={{relay_url}} RELAY_REQUEST_TIMEOUT_SECS=${RELAY_REQUEST_TIMEOUT_SECS:-} \
      cargo test -p pushharbor-conformance --test conformance
    CONFORMANCE_SECRETS={{secrets}} RELAY_LOG={{log}} cargo test -p pushharbor-conformance --test logs

# Conformance suite against the native server (SQLite) started with the suite's contract config
conformance-native:
    #!/usr/bin/env bash
    set -euo pipefail
    log=$(mktemp)
    metrics=$(mktemp)
    scripts/with-native.sh http://127.0.0.1:8080 "sqlite://$(mktemp -d)/pushharbor.db" "$log" \
      bash -c "RELAY_REQUEST_TIMEOUT_SECS=8 just conformance http://127.0.0.1:8080 $log && \
        curl -sf http://127.0.0.1:9080/metrics > $metrics"
    # Metrics count outcomes and carry no identifiers (same check as the logs).
    grep -q 'pushharbor_requests_total{method="POST",route="/v1/push/{id}",status="201"}' "$metrics"
    CONFORMANCE_SECRETS={{secrets}} RELAY_LOG=$metrics cargo test -q -p pushharbor-conformance --test logs

# Conformance suite against two native instances sharing a PostgreSQL database (Docker), plus
# the multi-instance test (shared limits, idempotency and pending registrations)
conformance-postgres:
    #!/usr/bin/env bash
    set -euo pipefail
    docker rm -f ph-postgres >/dev/null 2>&1 || true
    docker run -d --rm --name ph-postgres -p 127.0.0.1:55432:5432 --tmpfs /var/lib/postgresql \
      -e POSTGRES_PASSWORD=pushharbor -e POSTGRES_DB=pushharbor postgres:17-alpine >/dev/null
    trap 'docker rm -f ph-postgres >/dev/null 2>&1 || true' EXIT
    for _ in $(seq 60); do docker exec ph-postgres pg_isready -q -U postgres -d pushharbor && break; sleep 0.5; done
    db=postgres://postgres:pushharbor@127.0.0.1:55432/pushharbor
    log=$(mktemp)
    scripts/with-native.sh http://127.0.0.1:8080 $db "$log" \
      env PUSHHARBOR_LISTEN=127.0.0.1:8081 scripts/with-native.sh http://127.0.0.1:8080 $db "$log.b" \
      bash -c "RELAY_REQUEST_TIMEOUT_SECS=8 just conformance http://127.0.0.1:8080 $log && \
        RELAY_URL=http://127.0.0.1:8080 RELAY_URL_2=http://127.0.0.1:8081 CONFORMANCE_SECRETS={{secrets}} \
        cargo test -p pushharbor-conformance --test multi_instance && \
        CONFORMANCE_SECRETS={{secrets}} RELAY_LOG=$log.b cargo test -p pushharbor-conformance --test logs"

# Conformance suite against the Workers adapter in `wrangler dev` (local workerd + Durable
# Objects). Needs node and worker-build (`cargo install worker-build@0.8.7`).
conformance-worker:
    #!/usr/bin/env bash
    set -euo pipefail
    log=$(mktemp)
    scripts/with-worker.sh http://127.0.0.1:8787 "$log" just conformance http://127.0.0.1:8787 "$log"

# Moving between hosting options (PH-23): Workers -> native SQLite -> native PostgreSQL ->
# Workers via export/import, all three relays running with one origin (Docker for PostgreSQL)
conformance-migration:
    #!/usr/bin/env bash
    set -euo pipefail
    docker rm -f ph-postgres >/dev/null 2>&1 || true
    docker run -d --rm --name ph-postgres -p 127.0.0.1:55432:5432 --tmpfs /var/lib/postgresql \
      -e POSTGRES_PASSWORD=pushharbor -e POSTGRES_DB=pushharbor postgres:17-alpine >/dev/null
    trap 'docker rm -f ph-postgres >/dev/null 2>&1 || true' EXIT
    for _ in $(seq 60); do docker exec ph-postgres pg_isready -q -U postgres -d pushharbor && break; sleep 0.5; done
    origin=http://127.0.0.1:8080
    scripts/with-native.sh $origin "sqlite://$(mktemp -d)/pushharbor.db" "$(mktemp)" \
      env PUSHHARBOR_LISTEN=127.0.0.1:8081 scripts/with-native.sh $origin \
        postgres://postgres:pushharbor@127.0.0.1:55432/pushharbor "$(mktemp)" \
      scripts/with-worker.sh $origin "$(mktemp)" \
      env MIGRATION_ORIGIN=$origin CONFORMANCE_SECRETS={{secrets}} \
        MIGRATION_RELAYS=worker=http://127.0.0.1:8787,sqlite=http://127.0.0.1:8080,postgres=http://127.0.0.1:8081 \
        cargo test -p pushharbor-conformance --test migration -- --nocapture

# Install the interop senders' dependencies (needs node, go, docker; python runs via uv)
interop-setup:
    cd interop/node && npm ci --silent
    cd interop/go && go build -o ../../target/interop/go-send .
    cd examples/senders/node && npm ci --silent
    cd examples/senders/go && go build -o ../../../target/interop/example-go .
    docker run --rm -v "$PWD/interop/php":/app:Z -w /app composer:2 install -q --no-progress

# Sender interop (PH-22): Web Push libraries send to a relay (`native` or `worker`) behind a
# local TLS proxy on port 443, in a container so no root is needed (web-push-php drops the port
# from the VAPID aud; Node's web-push only speaks HTTPS)
interop relay="native" libs="node,python,go,php": interop-setup
    #!/usr/bin/env bash
    set -euo pipefail
    dir=target/interop; mkdir -p $dir
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=127.0.0.1 \
      -addext subjectAltName=IP:127.0.0.1 -keyout $dir/tls-key.pem -out $dir/tls-cert.pem 2>/dev/null
    port=$([ {{relay}} = worker ] && echo 8787 || echo 8080)
    docker run -d --rm --name ph-tls-proxy --network host -v "$PWD":/repo:Z -w /repo node:24-alpine \
      node interop/tls-proxy.mjs 443 $port $dir/tls-cert.pem $dir/tls-key.pem >/dev/null
    trap 'docker rm -f ph-tls-proxy >/dev/null 2>&1 || true' EXIT
    export RELAY_URL=http://127.0.0.1:$port INTEROP_LIBS={{libs}} INTEROP_CA=$PWD/$dir/tls-cert.pem \
      CONFORMANCE_SECRETS={{secrets}}
    test="cargo test -p pushharbor-conformance --test interop -- --nocapture"
    if [ {{relay}} = worker ]; then
      scripts/with-worker.sh https://127.0.0.1 "$(mktemp)" $test
    else
      scripts/with-native.sh https://127.0.0.1 "sqlite://$(mktemp -d)/pushharbor.db" "$(mktemp)" $test
    fi

# Smoke test of deploy/compose: the image built from this tree, Caddy in front, the full
# conformance suite, the log check, and SQLite surviving a container restart
deploy-test-compose:
    #!/usr/bin/env bash
    set -euo pipefail
    docker build -q -t pushharbor-native:dev . >/dev/null
    export FCM_SERVICE_ACCOUNT_FILE=$PWD/crates/conformance/fixtures/service-account.json PUSHHARBOR_DOMAIN=localhost:8443
    compose="docker compose -p ph-compose-test -f deploy/compose/docker-compose.yml -f deploy/compose/test.yml"
    $compose up -d --quiet-pull
    trap "$compose down -v >/dev/null 2>&1" EXIT
    for _ in $(seq 60); do curl -sf http://127.0.0.1:8080/v1/health >/dev/null && break; sleep 0.5; done
    for _ in $(seq 60); do curl -skf https://localhost:8443/v1/health >/dev/null && break; sleep 0.5; done
    curl -skf https://localhost:8443/v1/health && echo " <- through Caddy (TLS)"
    rm -f {{secrets}}
    CONFORMANCE_SECRETS={{secrets}} RELAY_URL=http://127.0.0.1:8080 RELAY_REQUEST_TIMEOUT_SECS=8 \
      cargo test -q -p pushharbor-conformance --test conformance
    auth="Authorization: Bearer conformance-admin-token-not-a-secret-0123456789"
    before=$(curl -sf -H "$auth" http://127.0.0.1:8080/v1/admin/export | wc -l)
    $compose restart relay >/dev/null
    for _ in $(seq 60); do curl -sf http://127.0.0.1:8080/v1/health >/dev/null && break; sleep 0.5; done
    after=$(curl -sf -H "$auth" http://127.0.0.1:8080/v1/admin/export | wc -l)
    echo "registrations before/after restart: $((before - 1))/$((after - 1))"
    [ "$before" -gt 1 ] && [ "$before" = "$after" ]
    log=$(mktemp); $compose logs --no-color relay caddy > "$log"
    CONFORMANCE_SECRETS={{secrets}} RELAY_LOG=$log cargo test -q -p pushharbor-conformance --test logs

# Smoke test of deploy/helm/pushharbor in a local kind cluster (PostgreSQL, two replicas)
deploy-test-helm:
    scripts/deploy-test-helm.sh

# Local emulation of deploy/cloudrun (Cloud SQL socket, mounted secret, no disk) + the suite
deploy-test-cloudrun:
    scripts/deploy-test-cloudrun.sh

# Run the native server
run-native *args:
    cargo run -p pushharbor-native -- {{args}}

# Everything CI runs
ci: lint audit test test-wasm build-wasm

# Bump every published version and the docs' install lines to <version> (e.g. 0.2.1), then check
# them against the tag. Then commit, merge to main and run `just release-tag <version>`.
release-prep version:
    #!/usr/bin/env bash
    set -euo pipefail
    new={{version}}
    old=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
    o=${old//./\\.}
    sed -i "/^\[workspace.package\]/,/^\[/s/^version = \"$o\"/version = \"$new\"/" Cargo.toml
    sed -i "s/pushharbor-core = { version = \"$o\"/pushharbor-core = { version = \"$new\"/" crates/native/Cargo.toml crates/worker/Cargo.toml
    sed -i "s/^VERSION_NAME=.*/VERSION_NAME=$new/" packages/android/gradle.properties
    sed -i "s/^version = '$o'/version = '$new'/; s/versionName \"$o\"/versionName \"$new\"/" packages/expo/android/build.gradle
    sed -i "s/^version: $o/version: $new/; s/^appVersion: \"$o\"/appVersion: \"$new\"/" deploy/helm/pushharbor/Chart.yaml
    sed -i "s/pushharbor-native:$o/pushharbor-native:$new/" deploy/cloudrun/service.yaml README.md
    sed -i "s/pushharbor-android:$o/pushharbor-android:$new/" README.md docs/android.md
    sed -i "s/\[v$o\](\(.*\)\/v$o)/[v$new](\1\/v$new)/" README.md
    sed -i "s/PUSHHARBOR_VERSION=$o/PUSHHARBOR_VERSION=$new/" docs/deploy.md
    (cd packages/expo && npm version "$new" --no-git-tag-version --allow-same-version >/dev/null)
    cargo update --workspace --quiet
    scripts/check-release-version.sh "v$new"
    echo "Left at $old (review; lockfiles and spec vectors excluded):"
    git grep -n "$o" -- ':!*.lock' ':!*package-lock.json' ':!docs/spec/vectors' ':!plans' || true

# Tag HEAD as v<version> and push the tag, which starts the release workflow; approve its publish
# jobs in GitHub Actions. Refuses unless the tree is clean, the versions match and HEAD is on main
# with passing CI (the workflow's preflight checks the same). Needs gh.
release-tag version:
    #!/usr/bin/env bash
    set -euo pipefail
    [ -z "$(git status --porcelain)" ] || { echo "working tree not clean"; exit 1; }
    scripts/check-release-version.sh "v{{version}}"
    scripts/check-release-commit.sh HEAD
    git tag "v{{version}}"
    git push origin "v{{version}}"
    echo "Pushed v{{version}}; approve the release: $(gh repo view --json url -q .url)/actions/workflows/release.yml"

# Android library: Kotlin unit tests (spec vectors) and build, plus the native example app.
# Without examples/android/app/google-services.json a placeholder is used (enough to build, not to receive pushes).
test-android:
    cd packages/android && ./gradlew -q testDebugUnitTest assembleDebug
    cd examples/android && { [ -f app/google-services.json ] || cp app/google-services.placeholder.json app/google-services.json; } \
      && ./gradlew -q :app:assembleDebug

# Android library's Maven Central bundle (unsigned; the release workflow signs and uploads it).
android-bundle:
    cd packages/android && rm -rf build/central-bundle && ./gradlew -q publishReleasePublicationToBundleRepository
    cd packages/android/build/central-bundle && find . -type f | sort

# Build the Expo module with the bundled Android library through the example app, and check the
# npm package carries the library (android-lib/). Kotlin unit tests run in packages/android.
# Without examples/expo/google-services.json a placeholder is used (enough to build, not to receive pushes).
test-expo:
    cd packages/expo && npm ci --silent && npx tsc \
      && npm pack --dry-run 2>&1 | grep -q 'android-lib/src/main/java/io/github/singhgur/pushharbor/Registrar.kt'
    cd examples/expo && npm ci --silent && { [ -f google-services.json ] || cp google-services.placeholder.json google-services.json; } \
      && npx tsc --noEmit && npx expo prebuild --platform android --clean > /dev/null
    cd examples/expo/android && ./gradlew -q :pushharbor-expo:assembleDebug

# Native relay with real FCM for the example app on an emulator or USB device: run it, then
# `adb reverse tcp:8080 tcp:8080` and register with relay URL http://127.0.0.1:8080.
# Needs examples/expo/service-account.json (Firebase service account; gitignored).
example-relay:
    PUSHHARBOR_ORIGIN=http://127.0.0.1:8080 PUSHHARBOR_LISTEN=127.0.0.1:8080 \
    PUSHHARBOR_DATABASE_URL="sqlite://$(mktemp -d)/pushharbor.db" \
    PUSHHARBOR_FCM_SERVICE_ACCOUNT_FILE=examples/expo/service-account.json \
    cargo run -q -p pushharbor-native
