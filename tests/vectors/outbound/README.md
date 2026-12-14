# Outbound interop vectors

`jwe/` holds JWEs that iya-sts's own encryption code made to TEST client keys
(each file carries its recipient's private JWK), copied from
sig-interop-vectors/outbound (regenerate with sig-interop-vectors/outbound/run.sh).
Data only: no iya-sts code is in this repository. `expect: "decrypts"` files
must decrypt to their `plaintext`; `--wrong-key` twins (`expect: "fails"`) must
fail with the library's one decryption error. `tests/outbound.cpp` runs them.

`rsa-1024-test-key.pem` is a TEST RSA key of 1024 bits, made with the OpenSSL
CLI, that `tests/outbound.cpp` uses to check that a key under 2048 bits is
refused, so the tests never generate a weak key.
