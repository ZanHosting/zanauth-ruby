# Contributing

Issues and pull requests are welcome. To run the test suite:

```sh
./test.sh        # ruby -w test/offline.rb
```

- **Ruby version:** Use Ruby 3.3 or newer. The tests don't require network access or a ZanAuth account. ML-DSA tests run only when Ruby is built against OpenSSL 3.5 or newer.
- **No external dependencies:** This gem relies only on Ruby's standard library, and pull requests shouldn't add any gem dependencies.
- **Generated API client:** `lib/zanauth/api_generated.rb` is generated from ZanAuth's OpenAPI document. Fixes to it belong in the generator rather than in this file, so please open an issue and we'll update the generator.
- **Tests and error hygiene:** Any change that alters what the SDK sends, verifies, or seals must include a test in `test/offline.rb`. Errors must never contain a token, secret, or authorization code.
- **Cross-SDK consistency:** Keep the public API aligned with ZanAuth's other SDKs (`sign_in`, `session`, `sign_out`, `tokens`, `request`, `machine`, and `account`).

By contributing, you agree that your contribution will be licensed under the Apache License 2.0, matching the rest of the project.
