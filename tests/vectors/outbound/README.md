# Outbound interop vectors

`jwe/` holds JWEs that iya-sts's own encryption code made to TEST client keys
(each file carries its recipient's private JWK), copied from
sig-interop-vectors/outbound (regenerate with sig-interop-vectors/outbound/run.sh).
Data only: no iya-sts code is in this repository. `expect: "decrypts"` files
must decrypt to their `plaintext`; `--wrong-key` twins (`expect: "fails"`) must
fail with the library's one decryption error. `tests/outbound.cpp` runs them.
