# ironsql-testsuite

Integration tests against a real SQL Server. They are skipped unless `IRONSQL_TEST_SERVER` is set.

```sh
./testsuite/gen-cert.sh
docker compose -f testsuite/docker-compose.yml up -d --wait
IRONSQL_TEST_SERVER=localhost,14330 cargo test -p ironsql-testsuite
```

Environment variables:

- `IRONSQL_TEST_SERVER`: `host,port` of the server (required)
- `IRONSQL_TEST_PASSWORD`: `sa` password (default: the one in `testsuite/docker-compose.yml`)
- `IRONSQL_TEST_STRICT`: run the TDS 8.0 strict encryption test (needs SQL Server 2025 on Linux)
- `IRONSQL_TEST_CA`: CA certificate of the server (default: `testsuite/certs/ca.crt`); strict encryption and
  certificate validation tests are skipped when it does not exist
