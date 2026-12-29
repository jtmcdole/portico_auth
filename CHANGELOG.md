# Change Log

All notable changes to this project will be documented in this file.
See [Conventional Commits](https://conventionalcommits.org) for commit guidelines.

## 2026-12-29

### Changes

---

Packages with breaking changes:

 - [`portico_auth_client` - `v2.0.0`](#portico_auth_client---v200)
 - [`portico_auth_credentials` - `v2.0.0`](#portico_auth_credentials---v200)
 - [`portico_auth_roles` - `v2.0.0`](#portico_auth_roles---v200)
 - [`portico_auth_server_frog` - `v2.0.0`](#portico_auth_server_frog---v200)
 - [`portico_auth_server_shelf` - `v2.0.0`](#portico_auth_server_shelf---v200)
 - [`portico_auth_storage_sqlite` - `v2.0.0`](#portico_auth_storage_sqlite---v200)
 - [`portico_auth_storage_yaml` - `v2.0.0`](#portico_auth_storage_yaml---v200)
 - [`portico_auth_tokens` - `v2.0.0`](#portico_auth_tokens---v200)

Packages with other changes:

 - There are no other changes in this release.

---

#### `portico_auth_client` - `v2.0.0`

 - **FIX**: avoid self signed keys ([#10](https://github.com/jtmcdole/portico_auth/issues/10)). ([84035f21](https://github.com/jtmcdole/portico_auth/commit/84035f21289ea2e637d5fa16fbdcd3a9687e10f8))
 - **BREAKING** **FEAT**(client): add session epochs, HTTPS/redirect checks, and example fixes ([#19](https://github.com/jtmcdole/portico_auth/issues/19)). ([74cf5c7a](https://github.com/jtmcdole/portico_auth/commit/74cf5c7a4bb4bed0626d1b0425bef6eefd2ccabf))

#### `portico_auth_credentials` - `v2.0.0`

 - **REFACTOR**: use `yaml_edit` for string handling  ([#6](https://github.com/jtmcdole/portico_auth/issues/6)). ([2f711662](https://github.com/jtmcdole/portico_auth/commit/2f711662081453456d4a70946d6d6e54c0f913ae))
 - **FIX**: tests timing out (argon2id in tests == bad) ([#1](https://github.com/jtmcdole/portico_auth/issues/1)). ([53054cdc](https://github.com/jtmcdole/portico_auth/commit/53054cdc11054102716351167fed70d3631a08bb))
 - **FEAT**: change password + invalidation ([#7](https://github.com/jtmcdole/portico_auth/issues/7)). ([1dc2da3f](https://github.com/jtmcdole/portico_auth/commit/1dc2da3f2d631ca47f7a05e6ed8a54afbb22efb8))
 - **FEAT**: Initial release v1.0.0. ([606938bd](https://github.com/jtmcdole/portico_auth/commit/606938bdfb31f5f86b8c65c0fb9a05e58342d0c9))
 - **BREAKING** **FEAT**(credentials,roles): harden credentials, RBAC, and storage ([#15](https://github.com/jtmcdole/portico_auth/issues/15)). ([34afa422](https://github.com/jtmcdole/portico_auth/commit/34afa4228784c92268a81df5c2158f0f9a980dda))

#### `portico_auth_roles` - `v2.0.0`

 - **REFACTOR**: use `yaml_edit` for string handling  ([#6](https://github.com/jtmcdole/portico_auth/issues/6)). ([2f711662](https://github.com/jtmcdole/portico_auth/commit/2f711662081453456d4a70946d6d6e54c0f913ae))
 - **FEAT**: Initial release v1.0.0. ([606938bd](https://github.com/jtmcdole/portico_auth/commit/606938bdfb31f5f86b8c65c0fb9a05e58342d0c9))
 - **BREAKING** **FEAT**(credentials,roles): harden credentials, RBAC, and storage ([#15](https://github.com/jtmcdole/portico_auth/issues/15)). ([34afa422](https://github.com/jtmcdole/portico_auth/commit/34afa4228784c92268a81df5c2158f0f9a980dda))

#### `portico_auth_server_frog` - `v2.0.0`

 - **FIX**: avoid self signed keys ([#10](https://github.com/jtmcdole/portico_auth/issues/10)). ([84035f21](https://github.com/jtmcdole/portico_auth/commit/84035f21289ea2e637d5fa16fbdcd3a9687e10f8))
 - **BREAKING** **FEAT**(client): add session epochs, HTTPS/redirect checks, and example fixes ([#19](https://github.com/jtmcdole/portico_auth/issues/19)). ([74cf5c7a](https://github.com/jtmcdole/portico_auth/commit/74cf5c7a4bb4bed0626d1b0425bef6eefd2ccabf))
 - **BREAKING** **FEAT**(server): harden Shelf and Frog HTTP checks, RBAC, and deletion ([#18](https://github.com/jtmcdole/portico_auth/issues/18)). ([ec69be4d](https://github.com/jtmcdole/portico_auth/commit/ec69be4d1171aa7a2d53301ae8f75c44fc924e83))

#### `portico_auth_server_shelf` - `v2.0.0`

 - **FIX**: avoid self signed keys ([#10](https://github.com/jtmcdole/portico_auth/issues/10)). ([84035f21](https://github.com/jtmcdole/portico_auth/commit/84035f21289ea2e637d5fa16fbdcd3a9687e10f8))
 - **BREAKING** **FEAT**(client): add session epochs, HTTPS/redirect checks, and example fixes ([#19](https://github.com/jtmcdole/portico_auth/issues/19)). ([74cf5c7a](https://github.com/jtmcdole/portico_auth/commit/74cf5c7a4bb4bed0626d1b0425bef6eefd2ccabf))
 - **BREAKING** **FEAT**(server): harden Shelf and Frog HTTP checks, RBAC, and deletion ([#18](https://github.com/jtmcdole/portico_auth/issues/18)). ([ec69be4d](https://github.com/jtmcdole/portico_auth/commit/ec69be4d1171aa7a2d53301ae8f75c44fc924e83))
 - **BREAKING** **FEAT**(credentials,roles): harden credentials, RBAC, and storage ([#15](https://github.com/jtmcdole/portico_auth/issues/15)). ([34afa422](https://github.com/jtmcdole/portico_auth/commit/34afa4228784c92268a81df5c2158f0f9a980dda))
 - **BREAKING** **FEAT**(tokens): harden token crypto, header checks, and refresh CAS ([#14](https://github.com/jtmcdole/portico_auth/issues/14)). ([1887bc74](https://github.com/jtmcdole/portico_auth/commit/1887bc742912164d746f0f706db7b29945cc0aa6))

#### `portico_auth_storage_sqlite` - `v2.0.0`

 - **FIX**: avoid self signed keys ([#10](https://github.com/jtmcdole/portico_auth/issues/10)). ([84035f21](https://github.com/jtmcdole/portico_auth/commit/84035f21289ea2e637d5fa16fbdcd3a9687e10f8))
 - **BREAKING** **FEAT**(credentials,roles): harden credentials, RBAC, and storage ([#15](https://github.com/jtmcdole/portico_auth/issues/15)). ([34afa422](https://github.com/jtmcdole/portico_auth/commit/34afa4228784c92268a81df5c2158f0f9a980dda))
 - **BREAKING** **FEAT**(tokens): harden token crypto, header checks, and refresh CAS ([#14](https://github.com/jtmcdole/portico_auth/issues/14)). ([1887bc74](https://github.com/jtmcdole/portico_auth/commit/1887bc742912164d746f0f706db7b29945cc0aa6))

#### `portico_auth_storage_yaml` - `v2.0.0`

 - **FIX**: avoid self signed keys ([#10](https://github.com/jtmcdole/portico_auth/issues/10)). ([84035f21](https://github.com/jtmcdole/portico_auth/commit/84035f21289ea2e637d5fa16fbdcd3a9687e10f8))
 - **BREAKING** **FIX**(storage_yaml): serialize YAML writes, evict stale reloads, and harden IO ([#17](https://github.com/jtmcdole/portico_auth/issues/17)). ([31f50d54](https://github.com/jtmcdole/portico_auth/commit/31f50d541604235607fbc83f2ea6684601cc2f64))
 - **BREAKING** **FEAT**(credentials,roles): harden credentials, RBAC, and storage ([#15](https://github.com/jtmcdole/portico_auth/issues/15)). ([34afa422](https://github.com/jtmcdole/portico_auth/commit/34afa4228784c92268a81df5c2158f0f9a980dda))
 - **BREAKING** **FEAT**(tokens): harden token crypto, header checks, and refresh CAS ([#14](https://github.com/jtmcdole/portico_auth/issues/14)). ([1887bc74](https://github.com/jtmcdole/portico_auth/commit/1887bc742912164d746f0f706db7b29945cc0aa6))

#### `portico_auth_tokens` - `v2.0.0`

 - **FIX**: avoid self signed keys ([#10](https://github.com/jtmcdole/portico_auth/issues/10)). ([84035f21](https://github.com/jtmcdole/portico_auth/commit/84035f21289ea2e637d5fa16fbdcd3a9687e10f8))
 - **BREAKING** **FEAT**(credentials,roles): harden credentials, RBAC, and storage ([#15](https://github.com/jtmcdole/portico_auth/issues/15)). ([34afa422](https://github.com/jtmcdole/portico_auth/commit/34afa4228784c92268a81df5c2158f0f9a980dda))
 - **BREAKING** **FEAT**(tokens): harden token crypto, header checks, and refresh CAS ([#14](https://github.com/jtmcdole/portico_auth/issues/14)). ([1887bc74](https://github.com/jtmcdole/portico_auth/commit/1887bc742912164d746f0f706db7b29945cc0aa6))

