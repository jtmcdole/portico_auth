## 2.0.0

> Note: This release has breaking changes.

 - **FIX**: avoid self signed keys ([#10](https://github.com/jtmcdole/portico_auth/issues/10)). ([84035f21](https://github.com/jtmcdole/portico_auth/commit/84035f21289ea2e637d5fa16fbdcd3a9687e10f8))
 - **BREAKING** **FIX**(storage_yaml): serialize YAML writes, evict stale reloads, and harden IO ([#17](https://github.com/jtmcdole/portico_auth/issues/17)). ([31f50d54](https://github.com/jtmcdole/portico_auth/commit/31f50d541604235607fbc83f2ea6684601cc2f64))
 - **BREAKING** **FEAT**(credentials,roles): harden credentials, RBAC, and storage ([#15](https://github.com/jtmcdole/portico_auth/issues/15)). ([34afa422](https://github.com/jtmcdole/portico_auth/commit/34afa4228784c92268a81df5c2158f0f9a980dda))
 - **BREAKING** **FEAT**(tokens): harden token crypto, header checks, and refresh CAS ([#14](https://github.com/jtmcdole/portico_auth/issues/14)). ([1887bc74](https://github.com/jtmcdole/portico_auth/commit/1887bc742912164d746f0f706db7b29945cc0aa6))

# Changelog

## 1.1.1

- dependency bump for portico_auth_tokens

## 1.1.0

- invalidate all credentials for user

## 1.0.1

- Move to `yaml_edit` to handle strings better

## 1.0.0

- Initial version.
