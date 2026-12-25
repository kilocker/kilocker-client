# kilocker-sidecar release note (template)

Copy this block into `RELEASES.md` for each release; fill it from the `build.json` that `build.sh` wrote,
never by hand. The two hashes are what anyone checks their own build against.

```
kilocker-sidecar <version>
source commit   <full sha>                       (git tag sidecar-<version>, if tagged)
built with      packaging/sidecar/build.sh --out <dir> --commit <full sha>
                BuildKit <BUILDKIT in build.sh>, base <ARG BASE in Dockerfile>, SOURCE_DATE_EPOCH <n>
wheel           kilocker_client-<version>-py3-none-any.whl  sha256 <wheel_sha256>
image           linux/amd64  digest <image_digest>  (config <image_config>)
checked         two clean builds on <machine A> and <machine B> gave these same values: <where the build logs are kept>
```

## How anyone checks it

1. `git clone https://github.com/kilocker/kilocker-client` (a full clone, not `--depth 1`: the build
   time comes from the commit history) and pass the release's commit to `--commit` (only the committed
   tree is built, so local edits make no difference).
2. With docker and its buildx plugin (amd64 machine; on arm64 add `--wheel-only` for the wheel alone):
   `packaging/sidecar/build.sh --out ./sidecar-build --commit <full sha>`
3. Compare the printed `wheel ... sha256` and `image digest` with the release note. Both must match
   exactly. The image is loaded as `kilocker-sidecar:<version>`; `docker image inspect` shows the same
   digest (containerd image store) or the same config id (classic store).
4. A mismatch means a different input: check the commit, then that `build.sh` printed the pinned BuildKit
   image and base. Report it rather than using the image.
