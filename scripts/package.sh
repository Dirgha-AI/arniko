#!/usr/bin/env bash
#
# Build the four distribution artifacts from this checkout: the release tarball,
# a Debian package, an RPM, and the values the Homebrew formula pins.
#
#   ./scripts/package.sh                all of them
#   ./scripts/package.sh tgz            the release tarball only
#   ./scripts/package.sh deb            the .deb
#   ./scripts/package.sh rpm            the .rpm
#   ./scripts/package.sh --no-build     reuse dist/ instead of rebuilding it
#   ./scripts/package.sh pins [asset]   write a tarball's sha256 into the formula;
#                                       name the release asset, or dist-pkg/'s
#
# Artifacts land in dist-pkg/, which is ignored by git. The version comes from
# package.json and nowhere else.
#
# The tarball is reproducible from the commit: it is packed from `git archive HEAD`
# with `pnpm pack`, which normalises every mtime and file mode it writes. The one
# input outside the commit is the compiled native VEX addon, so a release
# publishes its own digest and the formula follows it.
#
# The .rpm is built inside a Fedora container when rpmbuild is not on this
# machine, because the rpm payload is the same tree and rpmbuild is the only tool
# that can seal it. Set ARNIKO_RPM_IMAGE to change the container.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/dist-pkg"
VERSION="$(node -p "require('$ROOT/package.json').version")"
TARBALL="dirgha-arniko-$VERSION.tgz"
RPM_IMAGE="${ARNIKO_RPM_IMAGE:-fedora:41}"

BUILD=1
UPDATE_PINS=0
PIN_ASSET=""
TARGETS=()

usage() {
  sed -n '2,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --no-build) BUILD=0 ;;
    --update-pins) UPDATE_PINS=1 ;;
    -h | --help) usage; exit 0 ;;
    pins) UPDATE_PINS=1; TARGETS+=("pins") ;;
    tgz | deb | rpm | all) TARGETS+=("$1") ;;
    -* ) echo "package.sh: unknown argument $1" >&2; usage >&2; exit 2 ;;
    *) PIN_ASSET="$1" ;;
  esac
  shift
done

if [ ${#TARGETS[@]} -eq 0 ]; then TARGETS=(all); fi
if printf '%s\n' "${TARGETS[@]}" | grep -qx all; then TARGETS=(tgz deb rpm); fi

say() { printf '\n== %s\n' "$*"; }

mkdir -p "$OUT"

# One build at a time. The stages share dist-pkg/, so two runs interleave their
# payload trees and produce a package built from another run's files. The lock is
# on the output directory, and it is released when this script exits.
exec 9>"$OUT/.lock"
if command -v flock >/dev/null 2>&1; then
  if ! flock -n 9; then
    echo "package.sh: another build is using $OUT; wait for it or remove $OUT/.lock" >&2
    exit 2
  fi
else
  # util-linux is not on stock macOS. Without it the build proceeds unlocked,
  # which is correct for one user and wrong for two; say which one happened.
  echo "package.sh: no flock on this machine, building without the output lock" >&2
fi

build_tree() {
  if [ "$BUILD" -eq 1 ]; then
    say "build"
    ( cd "$ROOT" && pnpm build )
  fi
}

# The release tarball: what `npm pack` produces, which is what the formula and the
# tarball install step both fetch.
pack_tarball() {
  build_tree
  say "tarball $TARBALL"
  # Packed from the commit, not from this working tree. `files` in package.json
  # names directories, and npm takes them from disk: a `native/` left by an
  # earlier build, or any untracked file inside one of those paths, changes the
  # sha256 of an artifact a release then publishes. The pin would then match the
  # machine that built it and nothing else.
  local stage="$OUT/pack-root"
  rm -rf "$stage"
  mkdir -p "$stage"
  git -C "$ROOT" archive --format=tar HEAD | tar -x -C "$stage"
  rm -rf "$stage/dist"
  cp -a "$ROOT/dist" "$stage/dist"
  if [ -d "$ROOT/native" ] && [ -n "$(ls -A "$ROOT/native" 2>/dev/null)" ]; then
    rm -rf "$stage/native"
    cp -a "$ROOT/native" "$stage/native"
  else
    # Without the addon the tarball carries the TypeScript engine only, which is
    # a different artifact with a different sha256. A release is built where
    # cargo exists; this says so rather than letting the pin depend silently on
    # which machine ran the build.
    echo "package.sh: no native VEX addon in native/, so $TARBALL will not match a release built with cargo" >&2
  fi
  rm -f "$OUT/$TARBALL"
  # pnpm pack, not npm pack. The two write different package.json files: pnpm
  # keeps only the lifecycle scripts a consumer needs, npm keeps the whole
  # scripts block. The release is packed with pnpm, so a local build must be too
  # or its sha256 is a different artifact's.
  ( cd "$stage" && pnpm pack --ignore-scripts --pack-destination "$OUT" >/dev/null )
  rm -rf "$stage"
  ( cd "$OUT" && sha256sum "$TARBALL" | tee "$TARBALL.sha256" )
}

# The payload: the package installed with its production dependencies beside it,
# so the target machine needs no network and no compiler.
stage_payload() {
  local stage="$1"
  rm -rf "$stage"
  mkdir -p "$stage/usr/lib/arniko" "$stage/usr/bin" "$stage/DEBIAN"
  npm install --prefix "$stage/usr/lib/arniko" --omit=dev --install-strategy=hoisted \
    --no-audit --no-fund --loglevel=error "$OUT/$TARBALL" >/dev/null
  install -m 0755 "$ROOT/packaging/bin/arniko" "$stage/usr/bin/arniko"
}

install_completions() {
  local stage="$1"
  local node
  node="$(command -v node)"
  mkdir -p "$stage/usr/share/bash-completion/completions" \
    "$stage/usr/share/zsh/site-functions" \
    "$stage/usr/share/fish/vendor_completions.d"
  "$node" "$stage/usr/lib/arniko/node_modules/@dirgha/arniko/dist/cli.js" completion bash \
    > "$stage/usr/share/bash-completion/completions/arniko"
  "$node" "$stage/usr/lib/arniko/node_modules/@dirgha/arniko/dist/cli.js" completion zsh \
    > "$stage/usr/share/zsh/site-functions/_arniko"
  "$node" "$stage/usr/lib/arniko/node_modules/@dirgha/arniko/dist/cli.js" completion fish \
    > "$stage/usr/share/fish/vendor_completions.d/arniko.fish"
}

build_deb() {
  [ -f "$OUT/$TARBALL" ] || pack_tarball
  say "deb"
  local stage="$OUT/deb-root"
  stage_payload "$stage"
  install_completions "$stage"

  mkdir -p "$stage/usr/share/doc/arniko"
  install -m 0644 "$ROOT/LICENSE" "$ROOT/LICENSE-MPL-2.0" "$stage/usr/share/doc/arniko/"
  gzip -9 -n -c "$ROOT/packaging/debian/copyright" > "$stage/usr/share/doc/arniko/copyright"

  local installed_kb
  installed_kb="$(du -sk --exclude=DEBIAN "$stage" | cut -f1)"
  sed -e "s/@VERSION@/$VERSION/" -e "s/@INSTALLED_SIZE@/$installed_kb/" \
    "$ROOT/packaging/debian/control.in" > "$stage/DEBIAN/control"

  dpkg-deb --root-owner-group --build "$stage" "$OUT/arniko_${VERSION}-1_amd64.deb" >/dev/null
  rm -rf "$stage"
  dpkg-deb --info "$OUT/arniko_${VERSION}-1_amd64.deb" | sed -n '1,8p'
}

build_rpm() {
  [ -f "$OUT/$TARBALL" ] || pack_tarball
  say "rpm"
  local stage="$OUT/rpm-root"
  stage_payload "$stage"
  install_completions "$stage"

  sed -e "s/@VERSION@/$VERSION/" "$ROOT/packaging/rpm/arniko.spec" > "$OUT/arniko.spec"

  # rpmbuild wants one tarball holding lib/, bin/ and completions/, unpacked by
  # %setup into arniko-<version>/.
  local srcdir="$OUT/rpm-src/arniko-$VERSION"
  rm -rf "$OUT/rpm-src"
  mkdir -p "$srcdir"
  cp -a "$stage/usr/lib/arniko" "$srcdir/lib"
  mkdir -p "$srcdir/bin" "$srcdir/completions"
  install -m 0755 "$ROOT/packaging/bin/arniko" "$srcdir/bin/arniko"
  cp "$stage/usr/share/bash-completion/completions/arniko" "$srcdir/completions/arniko.bash"
  cp "$stage/usr/share/zsh/site-functions/_arniko" "$srcdir/completions/_arniko"
  cp "$stage/usr/share/fish/vendor_completions.d/arniko.fish" "$srcdir/completions/arniko.fish"
  install -m 0644 "$ROOT/LICENSE" "$ROOT/LICENSE-MPL-2.0" "$srcdir/"

  if command -v rpmbuild >/dev/null 2>&1; then
    build_rpm_locally "$srcdir"
  else
    say "rpmbuild is not on this machine; building in $RPM_IMAGE"
    build_rpm_in_container "$srcdir"
  fi

  rm -rf "$stage" "$OUT/rpm-src"
  ls -l "$OUT"/*.rpm
}

build_rpm_locally() {
  local srcdir="$1"
  mkdir -p "$OUT/rpmbuild"
  tar -czf "$OUT/rpmbuild/arniko-$VERSION.tar.gz" -C "$(dirname "$srcdir")" "arniko-$VERSION"
  rpmbuild -bb "$OUT/arniko.spec" \
    --define "_topdir $OUT/rpmbuild" \
    --define "_sourcedir $OUT/rpmbuild" >/dev/null
  find "$OUT/rpmbuild/RPMS" -name '*.rpm' -exec cp {} "$OUT/" \;
}

build_rpm_in_container() {
  local srcdir="$1"
  tar -czf "$OUT/rpm-src.tgz" -C "$(dirname "$srcdir")" "arniko-$VERSION"
  docker run --rm -v "$OUT:/out" "$RPM_IMAGE" bash -c '
    set -euo pipefail
    dnf -y -q install rpm-build >/dev/null
    mkdir -p /build/SOURCES
    cp /out/rpm-src.tgz /build/SOURCES/arniko-'"$VERSION"'.tar.gz
    rpmbuild -bb /out/arniko.spec --define "_topdir /build" --define "_sourcedir /build/SOURCES" >/dev/null
    cp /build/RPMS/*/*.rpm /out/
  '
  rm -f "$OUT/rpm-src.tgz"
}

update_pins() {
  # The formula pins the published release asset, never a local rebuild. A build
  # of the same commit on another machine produces different bytes because the
  # tarball carries a compiled Rust addon, so a pin taken from `./scripts/package.sh
  # tgz` would fail for everyone who downloads the release. Name the asset:
  #
  #   ./scripts/package.sh pins release-v0.2.2/dirgha-arniko-0.2.2.tgz
  #
  # With no argument it pins what is in dist-pkg/, which is right only when that
  # file came from the release.
  local asset="${1:-$OUT/$TARBALL}"
  if [ ! -f "$asset" ]; then
    echo "package.sh: no tarball at $asset to pin" >&2
    return 2
  fi
  say "pinning $(basename "$asset") in packaging/homebrew/arniko.rb"
  local sha
  sha="$(sha256sum "$asset" | cut -d' ' -f1)"
  if [ "$(basename "$asset")" != "$TARBALL" ]; then
    echo "package.sh: $asset is not named $TARBALL, which is the name the formula fetches" >&2
    return 2
  fi
  local formula="$ROOT/packaging/homebrew/arniko.rb"
  sed -i \
    -e "s|releases/download/v[0-9][^/]*/dirgha-arniko-[0-9][^\"]*\.tgz|releases/download/v$VERSION/dirgha-arniko-$VERSION.tgz|" \
    -e "s|sha256 \"[0-9a-f]*\"|sha256 \"$sha\"|" \
    "$formula"
  printf 'version %s\nsha256  %s\n' "$VERSION" "$sha"
}

for target in "${TARGETS[@]}"; do
  case "$target" in
    tgz) pack_tarball; BUILT=1 ;;
    deb) build_deb; BUILT=1 ;;
    rpm) build_rpm; BUILT=1 ;;
    pins) : ;;
  esac
done

# The release directory also carries the project's own SBOM and a checksums
# file over every artifact it holds. Signing is a separate step and needs the
# key: `pnpm release:sign -- --dir dist-pkg`. Keeping it separate means a local
# build without a key still produces inspectable artifacts, and a release that
# claims to be signed always had a key.
if [ "${BUILT:-0}" -eq 1 ]; then
  say "self-SBOM"
  ( cd "$ROOT" && pnpm exec tsx scripts/supplychain.ts sbom --output "$OUT/sbom.cdx.json" )
  say "checksums"
  ( cd "$ROOT" && pnpm exec tsx scripts/supplychain.ts checksums --dir "$OUT" )
fi

if [ "$UPDATE_PINS" -eq 1 ]; then update_pins "$PIN_ASSET"; fi

say "artifacts"
ls -lh "$OUT" | grep -E '\.(tgz|deb|rpm)$|\.sha256$' || true
