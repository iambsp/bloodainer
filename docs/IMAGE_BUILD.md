# Blood OCI image build

On macOS arm64 with Blood 0.0.26, the standalone driver creates a new OCI image layout directory and prints the manifest digest.

```sh
scratch=$(mktemp -d)
tests/image-build/compile.sh "$scratch/bloodainer-image-build"
mkdir "$scratch/context"
cp -p /path/to/static-linux-arm64-executable "$scratch/context/probe"
printf '%s\n' 'build marker' > "$scratch/context/marker"
cat > "$scratch/context/Dockerfile" <<'DOCKERFILE'
FROM scratch
COPY probe /probe
COPY marker /marker
ENTRYPOINT ["/probe"]
CMD ["37"]
DOCKERFILE
"$scratch/bloodainer-image-build" "$scratch/context" Dockerfile "$scratch/layout" probe
python3 tests/image-build/verify.py --probe "$scratch/context/probe"
```

The output includes `oci-layout`, `index.json`, and SHA-256-addressed blobs. The index maps the supplied reference to a linux/arm64 manifest through `org.opencontainers.image.ref.name`. A build with files emits one uncompressed USTAR layer; an empty scratch build emits zero layers. The layer descriptor and rootfs DiffID use the same SHA-256 for uncompressed tar. The builder normalizes ownership and timestamp to zero, directories to 0755, and files to 0644 or 0755 based on the source execute bits. Identical recipe and source bytes with the same execute-bit status produce identical OCI bytes. The builder leaves architecture validation of executables to the consumer.

The parent of the output must exist and the layout name must be new. The publisher stages privately under that parent, verifies byte counts and SHA-256 by rereading each staged file, and uses macOS exclusive rename to publish the layout in one step. Concurrent builds to the same output have one winner. A process killed mid-build can leave a private `.ba-image-*` staging directory. This is a per-layout content-addressed store with a per-build bound; callers manage aggregate disk usage and lifetime across exports.

## Supported recipe and context

- The first instruction is exactly `FROM scratch`. Supported follow-up instructions are uppercase `COPY`, `ENTRYPOINT`, and `CMD`. The latter two accept JSON string arrays and common JSON escapes. They use last assignment per field. Shell form, Unicode escape sequences, continuations, parser directives, and other instructions are unsupported.
- Each `COPY` takes one literal regular file from the context and a distinct absolute target. A target ending in slash uses the source basename. Intermediate target directories are emitted automatically. Use a trailing slash for an existing directory destination. Context and image paths support ASCII letters, digits, underscore, hyphen and dot, with slash separators. The builder rejects empty, dot, parent, and OCI whiteout path components, directory sources, symbolic links, hard-linked files, and special files.
- Ignore-file precedence is `<recipe>.dockerignore`, `.containerignore`, then `.dockerignore`. The first present file supplies the rules. Rules support literals, `*`, `?`, whole-component `**`, and ordered `!` exceptions, including matching against ancestor paths. Other pattern syntax fails the build. An explicitly ignored COPY source fails the build. Inputs are opened descriptor-relative with symlink rejection and exact component spelling. Use a quiescent context and a caller-controlled output parent.
- Limits are 64 KiB each for the recipe and ignore file, 256 ignore rules, 128 COPY instructions, 100 bytes per context/image path, 8 MiB per copied file, and 32 MiB per layer. RUN fails explicitly until an isolated guest build executor is wired in.

## Main package integration

Include `image_build.blood`, `image_layer.blood`, `image_store.blood` and `native/ba_image.c`. In the existing `package.blood` append these entries to `ffi.symbols`: `ba_image_context`, `ba_image_close`, `ba_image_read`, `ba_image_hash`, `ba_image_publish`. Append `native/ba_image.c` to `ffi.macos.c_sources`. CommonCrypto is provided by macOS; the builder requires no new framework entry.

Call `build_scratch_oci(context: str, recipe: str, output: str, reference: str) -> Result<str, str>` from the `bloodainer` namespace within `provide { ImageNative, std.mem.Arena } { ... }`. The recipe is relative to the context. Return an error and a failure exit code on `.Err(message)`; on `.Ok(digest)` the complete layout is available at `output`. See `tests/image-build/main.blood` for a standalone CLI adapter. The guest loader should resolve the reference from `index.json`, validate each descriptor's media type, size and digest, validate config platform and DiffIDs, and apply layers inside its isolated guest workflow.

## Interoperability and remaining scope

The integration verifier checks every descriptor against both the stored digest and size, inspects tar contents and mode, compares identical rebuilds and changed marker/config builds, and exercises concurrent publication and failure cases. ORAS 1.5.0 resolves the annotated reference and copies the layout and its three blobs into another local OCI layout byte for byte. macOS BSD tar reads the uncompressed layer. These are standalone builder and local OCI reader results. Stock Docker BuildKit and Podman build comparisons require a separately provisioned engine and were not run.

The OCI distribution path needs pinned manifest and platform selection, descriptor and uncompressed DiffID checks, bounded anonymous TLS transfers, safe handling of gzip/zstd layers and whiteouts, and a verified cache with quotas. A complete Dockerfile frontend additionally needs full ignore and copy semantics, multi-stage inputs and inheritance, variable expansion, metadata instructions, and guest-backed execution with explicit mount, network, and secret policies. BuildKit LLB, exporters and cache protocols and Podman CLI/Buildah options are separate compatibility surfaces.

- [OCI Image Layout](https://specs.opencontainers.org/image-spec/image-layout/)
- [OCI Image Config and DiffIDs](https://specs.opencontainers.org/image-spec/config/)
- [OCI layer format and whiteouts](https://specs.opencontainers.org/image-spec/layer/)
- [OCI Distribution](https://specs.opencontainers.org/distribution-spec/)
- [Dockerfile reference](https://docs.docker.com/reference/dockerfile/)
- [Docker build contexts and ignore files](https://docs.docker.com/build/concepts/context/)
- [Docker OCI exporter](https://docs.docker.com/build/exporters/oci-docker/)
- [BuildKit](https://github.com/moby/buildkit)
- [Podman build](https://docs.podman.io/en/latest/markdown/podman-build.1.html)
