# Releasing origin-ip-finder

The repository is `RapidDNS/origin-ip-finder`. Release tags use `vMAJOR.MINOR.PATCH`, optionally followed by a prerelease identifier such as `v0.1.0-rc.1`.

## Toolchain and checks

Official releases use Go **1.27.5**. CI tests Go 1.27.x on Linux, Windows, and macOS, and Go 1.26.x on Linux. The race detector runs on Linux, where the hosted runner supplies the C toolchain it requires. The release executables themselves are built with `CGO_ENABLED=0`.

The pinned version was checked against the [official Go downloads](https://go.dev/dl/) and [release policy](https://go.dev/doc/devel/release). Review it when preparing each release: Go supports the latest two major release lines. The minimum version in `go.mod` is a language compatibility floor, not a recommendation to ship an unsupported toolchain.

Run from the repository root with a supported Go installation:

```text
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./...
```

The last command needs a C compiler supported by Go's race detector. Linux CI runs it even when a local Windows machine does not have that compiler installed. Unit tests do not require a RapidDNS API key.

## Build locally

The same command runs in PowerShell, bash, and zsh:

```text
go run ./scripts/release.go -version v0.1.0 -commit YOUR_COMMIT -date 2026-12-21T00:00:00Z -out dist
```

Use the actual commit ID and timestamp. `-date` is RFC3339 and normalized to UTC. If omitted, version is `dev`, commit is `unknown`, and date is the current time. Always pass all three for published releases.

The script accepts these options:

| Option | Default | Purpose |
| --- | --- | --- |
| `-version` | `dev` | Version in filenames and binary metadata |
| `-commit` | `unknown` | Git commit in binary metadata |
| `-date` | Current UTC time | Build date and archive timestamps |
| `-out` | `dist` | Empty or new output directory |
| `-go` | `go` | Go executable name or full path |
| `-package` | `./cmd/origin-ip-finder` | Main package |
| `-targets` | All six targets below | Comma-separated target subset |

For example, `-targets windows/amd64` builds one Windows archive. Paths containing spaces must be quoted by the calling shell. When invoking the script through a Go executable outside `PATH`, also pass that executable with `-go` so the child builds use the same version.

The builder refuses a nonempty output directory. Choose a fresh directory such as `dist-v0.1.1` when rebuilding; it never removes existing artifacts. It injects `main.version`, `main.commit`, and `main.buildDate` with linker flags, disables VCS auto-stamping and CGO, and trims filesystem paths. Fixed source, toolchain, metadata, and build environment produce stable archive timestamps; changing the build date changes the binary and checksum.

## Release assets

| Target | Archive |
| --- | --- |
| Linux x86-64 | `origin-ip-finder_VERSION_linux_amd64.tar.gz` |
| Linux ARM64 | `origin-ip-finder_VERSION_linux_arm64.tar.gz` |
| Windows x86-64 | `origin-ip-finder_VERSION_windows_amd64.zip` |
| Windows ARM64 | `origin-ip-finder_VERSION_windows_arm64.zip` |
| macOS Intel | `origin-ip-finder_VERSION_darwin_amd64.tar.gz` |
| macOS Apple Silicon | `origin-ip-finder_VERSION_darwin_arm64.tar.gz` |

Each archive has one named directory containing the executable, `README.md`, `README_zh.md`, `LICENSE`, `data/providers.json`, `docs/networks.md`, and `docs/api.md`. All these files are required for packaging. `providers.json` is also uploaded separately for users who maintain their own network data file. `sha256sums.txt` covers all six archives and the standalone JSON.

The project code is MIT licensed. Third-party provider ranges retain their source provenance and applicable source terms; inclusion in a release does not assert that all third-party data has been relicensed under MIT. Review the source URLs and retrieval metadata in `data/providers.json` and [network data documentation](networks.md) before refreshing it.

Verify downloaded files on Linux with `sha256sum --check sha256sums.txt`, or on macOS with `shasum -a 256 -c sha256sums.txt`. On Windows, compare each published value with `Get-FileHash -Algorithm SHA256 .\ARCHIVE.zip`. Checksums detect accidental damage; they do not replace obtaining the release from the project's trusted GitHub repository. These archives are not platform-signed or notarized installers.

## Publish through GitHub Actions

1. Merge the reviewed source, documentation, and network data. Check that CI passes on the commit being released.
2. Create and push the version tag on that commit:

   ```text
   git tag -a v0.1.0 -m "Release v0.1.0"
   git push origin v0.1.0
   ```

3. The `Release` workflow repeats vet and race tests, builds all six archives with the tag's commit metadata, and verifies checksums.
4. A separate publishing job downloads those artifacts and creates a GitHub Release with generated notes and downloadable assets. Tags with a hyphen become prereleases.
5. Download the appropriate archive and check the reported version and checksum.

Pushing a matching tag publishes automatically. No personal access token is needed: build jobs have read access, and only the publishing job receives `contents: write`. Checkout does not persist credentials. The workflow uses full commit pins for official GitHub actions. Review new action releases before updating those pins.

The workflow deliberately does not overwrite an existing release or its assets. If publishing fails before a release exists, rerun the failed jobs. If an existing release needs correction, inspect its state and publish a new version rather than silently replacing downloaded binaries.

## Official action references

- [actions/checkout v7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1)
- [actions/setup-go v7.1.0](https://github.com/actions/setup-go/releases/tag/v7.1.0)
- [actions/upload-artifact v7.0.2](https://github.com/actions/upload-artifact/releases/tag/v7.0.2)
- [actions/download-artifact v8.0.2](https://github.com/actions/download-artifact/releases/tag/v8.0.2)
- [GitHub CLI release creation](https://cli.github.com/manual/gh_release_create)
