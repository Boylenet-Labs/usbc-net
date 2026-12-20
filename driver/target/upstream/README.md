# Pristine upstream baseline (test fixture only)

`linux-7.0.0-48/drivers/usb/host/xhci-dbgcap.{c,h}` are byte-identical copies of
Ubuntu `linux-source-7.0.0` `7.0.0-48.48` (`/usr/src/linux-source-7.0.0.tar.bz2`),
GPL-2.0-only as upstream. Their git blob ids (`6a9f73f`, `20ae4e7`) equal the pre-image
`index` lines of `patches/0001-*.patch`, which the tests assert.

They are never built or deployed. `scripts/check-v6-build.sh` and `driver/target/scripts/sync-dbgnet-patch.py --apply-check`
applies `patches/0001` + `0002` to them in a temp dir (`git apply --check` in CI) and
compiles functions from the resulting full post-image into userspace harnesses.
