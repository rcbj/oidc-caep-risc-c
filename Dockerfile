# `docker build --target test .` runs the suite in this image, then the same
# suite built with ThreadSanitizer (tests/tsan.sh). TSAN=required (CI) fails the
# build where TSan cannot run; the default skips it out loud.
# The demo image below does not run it.
FROM debian:trixie AS deps
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake pkg-config libssl-dev libjansson-dev ca-certificates curl xz-utils && rm -rf /var/lib/apt/lists/*
# libjwt 3.8.0, the standard JOSE library (src/crypto_table.cpp), built from its
# release archive checked against a pinned SHA-256 sum (trixie packages 1.17).
# The script is the one a consumer without such a package runs too.
COPY scripts/build-crypto-deps.sh /tmp/build-crypto-deps.sh
RUN sh /tmp/build-crypto-deps.sh /usr/local && rm /tmp/build-crypto-deps.sh

FROM deps AS test
ARG TSAN=auto
# python3 and openssl run scripts/trust_chain.py in tests/trust.c.
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake pkg-config libssl-dev libjansson-dev ca-certificates git python3 openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# Only what the build and the suite read, so a new trust chain in demo/ does not
# rebuild or retest anything.
COPY CMakeLists.txt VERSION ./
COPY cmake cmake
COPY include include
COPY src src
COPY tests tests
COPY scripts scripts
COPY demo/main.cpp demo/main.cpp
# The install script's own tests (scripts/test_*.py), with the HTTP layer stubbed.
RUN python3 -B -m unittest discover -s scripts -p 'test_*.py'
# With the embedded PEP (IYA_OIDC_PEP=ON, the default): every PEP test runs.
RUN cmake -S . -B /tmp/build -DCMAKE_BUILD_TYPE=Release -DIYA_OIDC_PEP=ON && cmake --build /tmp/build && ctest --test-dir /tmp/build --output-on-failure
# The same suite (with the PEP and the concurrency_* cases) under ThreadSanitizer.
RUN cmake -S . -B /tmp/build-tsan -DCMAKE_BUILD_TYPE=Debug -DIYA_OIDC_PEP=ON \
      "-DCMAKE_C_FLAGS=-fsanitize=thread -g -O1" "-DCMAKE_CXX_FLAGS=-fsanitize=thread -g -O1" \
      -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=thread -DCMAKE_SHARED_LINKER_FLAGS=-fsanitize=thread \
    && cmake --build /tmp/build-tsan \
    && TSAN=$TSAN sh tests/tsan.sh /tmp/build-tsan
# The installed package, static and shared, consumed through find_package.
RUN sh tests/package/check.sh iya_oidc iya_oidc IYA_OIDC /tmp/build
# Without it (IYA_OIDC_PEP=OFF): nothing of iya-pep is fetched or built, the
# rest of the suite runs, a pep section is refused at load, and the installed
# package is found and linked without iya_pep.
RUN cmake -S . -B /tmp/build-nopep -DCMAKE_BUILD_TYPE=Release -DIYA_OIDC_PEP=OFF \
    && cmake --build /tmp/build-nopep \
    && test -z "$(find /tmp/build-nopep -name 'libiya_pep*' -o -name 'iya_pep-src' | head -1)" \
    && ctest --test-dir /tmp/build-nopep --output-on-failure \
    && cmake --install /tmp/build-nopep --prefix /tmp/pkg-nopep >/dev/null \
    && test -z "$(find /tmp/pkg-nopep -name 'libiya_pep*' | head -1)" \
    && cmake -S tests/package -B /tmp/consumer-nopep -DCMAKE_PREFIX_PATH=/tmp/pkg-nopep \
       -Diya_oidc_EXPECTED_VERSION=$(tr -d '[:space:]' < VERSION) >/dev/null \
    && cmake --build /tmp/consumer-nopep >/dev/null && /tmp/consumer-nopep/consumer >/dev/null

FROM deps AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake pkg-config libssl-dev libjansson-dev ca-certificates git && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY CMakeLists.txt VERSION ./
COPY cmake cmake
COPY include include
COPY src src
COPY tests tests
COPY demo/main.cpp demo/main.cpp
RUN cmake -S . -B /tmp/build -DCMAKE_BUILD_TYPE=Release -DIYA_OIDC_PEP=ON && cmake --build /tmp/build --target oidc-caep-risc-demo

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 openssl curl ca-certificates libssl3 libjansson4 && rm -rf /var/lib/apt/lists/*
COPY --from=deps /usr/local/lib/libjwt.so* /usr/local/lib/
RUN ldconfig
WORKDIR /app
COPY --from=build /tmp/build/oidc-caep-risc-demo /app/oidc-caep-risc-demo
COPY scripts scripts
COPY LICENSE README.md VERSION ./
COPY demo/entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
# demo/ comes after the build. .dockerignore admits one file of demo/generated:
# idp-ca.pem, the iya-sts listener CA trust chain scripts/configure_iya_sts.py
# writes where tlsCa names it. When it exists, this COPY puts it at
# /app/demo/generated/idp-ca.pem; when it does not (a fresh clone, CI), the
# directory carries nothing from demo/generated and the build still succeeds.
# The client secret and keys never enter the image.
COPY demo demo
ENV PORT=3000
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s \
  CMD curl -fsS "http://127.0.0.1:$PORT/healthz" || exit 1
ENTRYPOINT ["/entrypoint.sh"]
CMD ["/app/oidc-caep-risc-demo"]
