# TLS fixtures

Test certificates made with `openssl`. They protect nothing, so the private keys are public on
purpose. Each file except `ca.pem` holds a certificate and its key.

| file | certificate |
| --- | --- |
| `ca.pem` | the test CA (certificate only; its key was discarded) |
| `good.pem` | `api.test` and `other.test`, issued by the CA |
| `wrong-name.pem` | another name, issued by the CA |
| `expired.pem` | `api.test`, issued by the CA, valid on 2020-01-01 only |
| `self-signed.pem` | `api.test`, not issued by the CA |

All but `expired.pem` are valid for decades. To replace one, make a new CA and all leaf files.
