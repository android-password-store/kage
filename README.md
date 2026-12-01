# kage ![Maven Central](https://img.shields.io/maven-central/v/com.github.android-password-store/kage?style=flat-square&label=Latest%20version) [![CodSpeed](https://img.shields.io/endpoint?url=https://codspeed.io/badge.json)](https://app.codspeed.io/android-password-store/kage?utm_source=badge)

<p align="center"><img alt="The age logo, an wireframe of St. Peters dome in Rome, with the text: age, file encryption" width="600" src="https://user-images.githubusercontent.com/1225294/132245842-fda4da6a-1cea-4738-a3da-2dc860861c98.png"></p>

kage is an implementation of the [age encryption protocol] for Kotlin/JVM and Android. The [reference Go implementation] and the third-party [Rust implementation] are being used as reference for the development of the library. The public APIs provided by the library correspond to the v1.2.0 release of age. If you find something missing, please file an issue.

The minimum supported Android version is API 26, and the minimum supported Java version is 17.

## Download

The library is available on [Maven Central]. Despite the 0.x versioning, we aim to make no further breaking changes to the kage APIs, and it will be incremented to 1.0.0 soon and follow strict Semantic Versioning going forward.

```kotlin
// build.gradle.kts
dependencies {
  implementation("com.github.android-password-store:kage:0.3.0")
}
```

Builds from the development branch can be obtained from [Sonatype's snapshots repository].

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
  repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
  repositories {
    exclusiveContent {
      forRepository { maven("https://oss.sonatype.org/content/repositories/snapshots") }
      filter { includeModule("com.github.android-password-store", "kage") }
    }
  }
}
```

```kotlin
// build.gradle.kts
dependencies {
  implementation("com.github.android-password-store:kage:0.4.0-SNAPSHOT")
}
```

Documentation for the latest tagged release can be found on [GitHub Pages](https://android-password-store.github.io/kage/).

## Post-quantum security

Files encrypted to legacy X25519 or SSH keys may become decryptable by future quantum computers. Generate new ML-KEM-768-X25519 keys and re-encrypt existing files; see the [age post-quantum guidance](https://age-encryption.org/pq-warning). Password encryption is post-quantum secure.

kage reads JVM system properties (not environment variables) on each operation:

- `kage.pqc.required`: `ALLOW_INSECURE` (default), `ALLOW_ONLY_DECRYPT`, or `YES`. The latter two reject encryption to legacy or unknown recipients; `YES` also rejects decryption of files with legacy or unknown stanzas.
- `kage.pqc.warnings`: `DEFAULT` (default), `VERBOSE`, or `SILENCE_I_KNOW_ITS_NOT_SAFE`. Warnings use the `kage.pqc` Java logger; verbose warnings include recipient class or stanza types, not key material.

Invalid property values are rejected. Custom recipients can assert post-quantum security by implementing `RecipientWithLabels` and returning the `postquantum` label. On decryption, unknown stanza types are conservatively considered insecure because labels are not stored in the file. These settings apply to operations through `Age`, not direct calls to recipient or identity methods.

## Benchmarks

Run `./gradlew :benchmarks:jmh` for public API throughput baselines using [JMH](https://github.com/openjdk/jmh). They are tracked continuously on [CodSpeed](https://app.codspeed.io/android-password-store/kage) using the CodSpeed JMH fork, which is included as a Git submodule under `third-party/codspeed-jvm`.

```shell
git submodule update --init third-party/codspeed-jvm
git -C third-party/codspeed-jvm submodule update --init --recursive jmh-fork
./gradlew jmh
```

Without the submodule, `./gradlew jmh` falls back to upstream JMH.

See [the benchmark guide](benchmarks/README.md) for vectors, measurement boundaries, result files and quick smoke checks.

## Goals

- Provide a library that can generate and parse age keys, as well as encrypt or decrypt bytes using said keys.
- Achieve parity with the [reference Go implementation]: everything that can be done with the `age` library should also be possible with the `kage` APIs

The current completion status can be tracked through [this MVP checklist](https://github.com/android-password-store/kage/issues/15)

## Non-goals

These can evolve over time, but for now the following are non-goals for our work on kage.

- Offer a user interface of any kind (CLI/GUI): The kage project intends to only be a library for other applications to build on
- Support plugins: The upstream implementation of plugins relies on binaries in `$PATH`, which is [impractical for mobile](https://github.com/FiloSottile/age/discussions/365#discussioncomment-1711442).

## Used by

- [Mage](https://github.com/ElCruncharino/mage) — an Android GUI for age file encryption.

## License

Licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or
   http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.

[age encryption protocol]: https://age-encryption.org/v1
[reference go implementation]: https://github.com/FiloSottile/age
[rust implementation]: https://github.com/str4d/rage
[sonatype's snapshots repository]: https://central.sonatype.com/service/rest/repository/browse/maven-snapshots/com/github/android-password-store/kage/
[maven central]: https://central.sonatype.com/
