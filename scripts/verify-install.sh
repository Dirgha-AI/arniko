#!/usr/bin/env bash
#
# Install Arniko the way a user would, in a clean container, and run a scan.
#
# One case per install path. Each case starts from an image that has nothing of
# ours on it, installs the artifact we ship, and then runs `packaging/verify/
# probe.sh`: a scan that must reach a planted credential at a known line, a scan
# of a clean tree that must come back clean, a commit gate that must refuse the
# credential, and completions that must parse.
#
#   ./scripts/verify-install.sh               every case
#   ./scripts/verify-install.sh npm deb       the named cases
#   ./scripts/verify-install.sh --list        the case names
#   ./scripts/verify-install.sh --keep        keep the containers this run made
#
# Cases: npm, deb, rpm, brew, container, action
#
# It exits non-zero when a case fails, and it fails a case that produced no
# evidence as well as one that produced the wrong evidence: a scan that printed
# nothing is a failure, not a pass.
#
# Requires docker. The artifacts come from dist-pkg/ and are built by
# scripts/package.sh when they are missing.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/dist-pkg"
PROBE="$ROOT/packaging/verify/probe.sh"
LOG="$OUT/verify-install.log"
VERSION="$(node -p "require('$ROOT/package.json').version")"
TARBALL="dirgha-arniko-$VERSION.tgz"

CASES=(pins npm deb rpm brew container action)
SELECTED=()
KEEP=0

usage() {
  sed -n '2,28p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --list) printf '%s\n' "${CASES[@]}"; exit 0 ;;
    --keep) KEEP=1 ;;
    -h | --help) usage; exit 0 ;;
    -*) echo "verify-install.sh: unknown argument $1" >&2; exit 2 ;;
    *) SELECTED+=("$1") ;;
  esac
  shift
done

if [ ${#SELECTED[@]} -eq 0 ]; then SELECTED=("${CASES[@]}"); fi

mkdir -p "$OUT"
# Appended, not truncated: the log is the record that the cases ran, and a run
# that overwrites the last one destroys the evidence for it.
printf '\n===== %s =====\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$LOG"

say() { printf '%s\n' "$*" | tee -a "$LOG"; }
detail() { printf '    %s\n' "$*" | tee -a "$LOG"; }

FAILED=()
PASSED=()

mkdir -p "$OUT/fixture"
TOKEN="ghp_$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 36)"
printf 'export const token = "%s";\n' "$TOKEN" > "$OUT/fixture/leak.js"
printf 'export function add(a, b) {\n  return a + b;\n}\n' > "$OUT/fixture/app.js"
FIXTURE="$OUT/fixture"

# The artifacts every case installs. Built once, reused, never rebuilt by a case.
ensure_artifacts() {
  if [ ! -f "$OUT/$TARBALL" ]; then
    say "building the release tarball"
    "$ROOT/scripts/package.sh" tgz >>"$LOG" 2>&1 || { say "could not build $TARBALL"; exit 1; }
  fi
}

# What the metadata of a package says, read from the package itself.
meta_check_deb() {
  local control
  control="$(dpkg-deb -f "$OUT/arniko_${VERSION}-1_amd64.deb")"
  grep -qxF "Version: ${VERSION}-1" <<< "$control" \
    || { detail "the .deb does not carry version ${VERSION}-1"; return 1; }
  grep -qF 'Depends: nodejs (>= 22.13)' <<< "$control" \
    || { detail "the .deb does not require nodejs 22.13 or newer"; return 1; }
  # The listing goes to a file: `grep -q` closes its input on the first match, and
  # with pipefail the printer's SIGPIPE turns a match into a failure.
  local listing="$OUT/deb-listing.txt"
  dpkg-deb -c "$OUT/arniko_${VERSION}-1_amd64.deb" 2>/dev/null | awk '{print $NF}' > "$listing"
  for path in ./usr/bin/arniko ./usr/lib/arniko/node_modules/@dirgha/arniko/dist/cli.js \
              ./usr/share/bash-completion/completions/arniko ./usr/share/zsh/site-functions/_arniko \
              ./usr/share/fish/vendor_completions.d/arniko.fish; do
    grep -qxF "$path" "$listing" || { detail "the .deb does not contain $path"; return 1; }
  done
  detail "the .deb declares version ${VERSION}-1, requires nodejs (>= 22.13), and carries the CLI and three completions"
}

meta_check_rpm() {
  local rpmfile
  rpmfile="$(ls "$OUT"/arniko-"$VERSION"-*.rpm 2>/dev/null | head -1)"
  [ -n "$rpmfile" ] || { detail "no .rpm for ${VERSION} in dist-pkg/"; return 1; }
  local probe
  probe="$(docker run --rm -v "$OUT:/artifacts:ro" fedora:41 bash -c '
    dnf -y -q install rpm >/dev/null 2>&1
    f=$(ls /artifacts/arniko-'"$VERSION"'-*.rpm | head -1)
    rpm -qp --qf "NAME=%{NAME}\nVERSION=%{VERSION}\n" "$f"
    rpm -qp --requires "$f"
    rpm -qlp "$f"
  ' 2>&1)"
  grep -qxF "VERSION=$VERSION" <<< "$probe" \
    || { detail "the .rpm does not carry version ${VERSION}"; return 1; }
  grep -qxF 'NAME=arniko' <<< "$probe" \
    || { detail "the .rpm is not named arniko"; return 1; }
  grep -qF 'nodejs >= 22.13' <<< "$probe" \
    || { detail "the .rpm does not require nodejs >= 22.13"; return 1; }
  grep -qxF '/usr/bin/arniko' <<< "$probe" \
    || { detail "the .rpm does not contain /usr/bin/arniko"; return 1; }
  detail "the .rpm declares version ${VERSION}, requires nodejs >= 22.13, and carries /usr/bin/arniko"
}

# The formula's pin against the artifact this tree produced. It reads both
# values; a pin left from an earlier tree fails here before any container starts.
case_pins() {
  say "pins: the formula against the tarball the last build produced"
  local sha formula_sha formula_version
  sha="$(cut -d' ' -f1 "$OUT/$TARBALL.sha256")"
  formula_sha="$(sed -n 's/^  sha256 "\([0-9a-f]*\)"$/\1/p' "$ROOT/packaging/homebrew/arniko.rb")"
  formula_version="$(sed -n "s|^  url .*/dirgha-arniko-\([0-9.]*\)\.tgz.$|\1|p" "$ROOT/packaging/homebrew/arniko.rb")"

  [ -n "$sha" ] || { detail "no sha256 file beside $TARBALL"; return 1; }
  [ -n "$formula_sha" ] || { detail "the formula carries no sha256 line"; return 1; }
  [ "$formula_version" = "$VERSION" ] \
    || { detail "the formula names ${formula_version:-no version}, the tree is $VERSION"; return 1; }
  if [ "$sha" != "$formula_sha" ]; then
    detail "the formula pins $formula_sha, the tarball is $sha; run scripts/package.sh pins"
    return 1
  fi
  detail "formula v$formula_version sha256 $formula_sha matches $TARBALL"
}

case_npm() {
  say "npm: node:22-alpine, npm install -g from the release tarball"
  docker run --rm -v "$OUT:/artifacts:ro" -v "$FIXTURE:/fixture:ro" -v "$PROBE:/probe.sh:ro" \
    node:22-alpine sh -c '
      set -e
      # The shells too: the probe checks that each completion parses, and a case
      # that installs none of them would report PASS having checked nothing.
      apk add --no-cache git bash zsh fish >/dev/null
      cd /artifacts
      echo "  checking the published sha256 before installing"
      sha256sum -c "'"$TARBALL"'.sha256"
      npm install -g --no-audit --no-fund "./'"$TARBALL"'" >/dev/null
      command -v arniko
      sh /probe.sh arniko /fixture' 2>&1 | tee -a "$LOG"
  return "${PIPESTATUS[0]}"
}

case_deb() {
  say "deb: debian:13, nodejs 22.13+ from NodeSource, apt-get install of the .deb"
  meta_check_deb || return 1
  docker run --rm -v "$OUT:/artifacts:ro" -v "$FIXTURE:/fixture:ro" -v "$PROBE:/probe.sh:ro" \
    debian:13 bash -c '
      set -e
      apt-get -qq update >/dev/null
      apt-get -qq install -y zsh fish git curl ca-certificates gnupg >/dev/null
      # Debian 13 ships Node 20, below the >=22.13 floor this package now
      # declares. A case that installed the .deb there would either assert the
      # old defect or fail on an unsatisfiable dependency; install a Node that
      # meets the floor, then let apt prove the package installs where it says
      # it can.
      curl -fsSL https://deb.nodesource.com/setup_22.x | bash - >/dev/null
      apt-get -qq install -y nodejs >/dev/null
      node --version
      apt-get -qq install -y /artifacts/arniko_'"$VERSION"'-1_amd64.deb >/dev/null
      dpkg -s arniko | grep -E "^(Package|Version|Depends):"
      sh /probe.sh arniko /fixture' 2>&1 | tee -a "$LOG"
  return "${PIPESTATUS[0]}"
}

case_rpm() {
  say "rpm: fedora:41, dnf install of the .rpm, nodejs from the distribution"
  meta_check_rpm || return 1
  docker run --rm -v "$OUT:/artifacts:ro" -v "$FIXTURE:/fixture:ro" -v "$PROBE:/probe.sh:ro" \
    fedora:41 bash -c '
      set -e
      dnf -y -q install zsh fish git >/dev/null
      dnf -y -q install /artifacts/arniko-'"$VERSION"'-1.fc41.x86_64.rpm >/dev/null
      rpm -q arniko
      node --version
      sh /probe.sh arniko /fixture' 2>&1 | tee -a "$LOG"
  return "${PIPESTATUS[0]}"
}

case_brew() {
  say "brew: Homebrew on Linux, installing the formula with its sha256 pin"
  # The formula fetches its tarball over HTTP. The release URL is not published
  # yet, so this case serves the same tarball from the host and rewrites only the
  # URL: the sha256 pin is left exactly as the formula carries it, and Homebrew
  # verifies it, so a formula pinned to the wrong artifact fails here.
  local port=18081

  # Refuse before any download when the port is already held. A server left by
  # an earlier run serves a deleted dist-pkg, so Homebrew would check the current
  # formula against yesterday's tarball and the case would pass or fail on the
  # wrong bytes. A named refusal keeps that an environment failure, not a formula
  # result.
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    detail "refusing to run: 127.0.0.1:$port is already held; stop the process on it and rerun"
    return 1
  fi

  # `exec` replaces the subshell with python3, so `$!` is the server's own pid.
  # Without it `kill $!` kills the subshell and leaks the child holding the port.
  ( cd "$OUT" && exec python3 -m http.server "$port" --bind 127.0.0.1 >/dev/null 2>&1 ) &
  local server=$!
  # Kill the server on every exit path, including a failed docker run or an
  # interrupt, and reap it so the port is free when the case returns.
  cleanup_brew_server() {
    if [ -n "$server" ]; then
      kill "$server" 2>/dev/null || true
      wait "$server" 2>/dev/null || true
      server=""
    fi
  }
  trap 'cleanup_brew_server' EXIT
  trap 'cleanup_brew_server; exit 130' INT
  trap 'cleanup_brew_server; exit 143' TERM
  sleep 1
  local testformula="$OUT/arniko-test.rb"
  sed -e "s|https://github.com/Dirgha-AI/arniko/releases/download/v$VERSION|http://127.0.0.1:$port|" \
    "$ROOT/packaging/homebrew/arniko.rb" > "$testformula"

  # A quoted heredoc holds the container script, so nothing in it is expanded
  # here: the nested `su - brewer -c "..."` below needs its own dollars to survive
  # to the shell that runs it.
  docker run -i --rm --network host -v "$OUT:/artifacts:ro" -v "$PROBE:/probe.sh:ro" \
    -v "$FIXTURE:/fixture:ro" debian:13 bash -s 2>&1 <<'CONTAINER' | tee -a "$LOG"
# pipefail, because `brew test ... | tail -3` otherwise reports tail's status and
# a failing formula test passes silently.
set -eo pipefail
apt-get -qq update >/dev/null
apt-get -qq install -y curl git build-essential procps file sudo zsh fish >/dev/null
useradd -m -s /bin/bash brewer
echo "brewer ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers
su - brewer -c 'NONINTERACTIVE=1 CI=1 /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"' 2>&1 | tail -3
su - brewer -c '
  set -eo pipefail
  export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1
  eval "$(/home/linuxbrew/.linuxbrew/bin/brew shellenv)"
  brew --version | head -1
  brew install node >/dev/null
  # A formula is installed from a tap, not from a path: `brew install ./x.rb`
  # reads the path as a tap name. A git-less local tap is how an unpublished
  # formula gets installed, and the sha256 pin is verified exactly as a
  # published one would be.
  brew tap-new --no-git local/verify >/dev/null
  tapdir=$(brew --repository)/Library/Taps/local/homebrew-verify
  mkdir -p "$tapdir/Formula"
  cp /artifacts/arniko-test.rb "$tapdir/Formula/arniko.rb"
  brew install local/verify/arniko 2>&1 | tail -4
  brew test local/verify/arniko 2>&1 | tail -3
'
/home/linuxbrew/.linuxbrew/bin/arniko --version
sh /probe.sh /home/linuxbrew/.linuxbrew/bin/arniko /fixture
CONTAINER
  local status=$?
  cleanup_brew_server
  trap - EXIT INT TERM
  return $status
}

case_container() {
  say "container: build the image, push it to a local registry, pin its digest, pull it back by that digest"
  local image="arniko-verify:$VERSION"
  docker build -q -t "$image" "$ROOT" >/dev/null 2>"$OUT/docker-build.log" || {
    detail "the image did not build: $(tail -3 "$OUT/docker-build.log" | tr '\n' '|')"
    return 1
  }

  local registry="arniko-registry-$$"
  docker run -d --rm --name "$registry" -p 127.0.0.1:0:5000 registry:2 >/dev/null
  local port
  port="$(docker port "$registry" 5000/tcp | head -1 | sed 's|.*:||')"
  for _ in $(seq 1 20); do
    curl -fsS "http://127.0.0.1:$port/v2/" >/dev/null 2>&1 && break
    sleep 0.5
  done

  docker tag "$image" "127.0.0.1:$port/arniko:$VERSION"
  docker push -q "127.0.0.1:$port/arniko:$VERSION" >/dev/null 2>&1 || {
    detail "the push to the local registry failed"
    docker kill "$registry" >/dev/null 2>&1
    return 1
  }
  local digest
  digest="$(docker inspect --format '{{index .RepoDigests 0}}' "127.0.0.1:$port/arniko:$VERSION" | sed 's/.*@//')"
  detail "tag 127.0.0.1:$port/arniko:$VERSION"
  detail "digest $digest"
  printf '%s\n' "$digest" > "$OUT/image-digest.txt"

  docker kill "$registry" >/dev/null 2>&1
  # The registry is gone, so this pull can only come from what is local: it proves
  # the digest names this image, not that a remote served it. --user 0 because the
  # image runs as `arniko`, and the probe installs git and writes a launcher; the
  # product's own user is not a thing this check is about.
  docker run --rm --user 0 -v "$FIXTURE:/fixture:ro" -v "$PROBE:/probe.sh:ro" --entrypoint sh \
    "127.0.0.1:$port/arniko@$digest" -c '
      set -e
      # The shells too: the probe checks that each completion parses and fails a
      # case that checked none.
      apk add --no-cache git bash zsh fish >/dev/null
      printf "#!/bin/sh\nexec node /app/dist/cli.js \"\$@\"\n" > /usr/local/bin/arniko
      chmod +x /usr/local/bin/arniko
      sh /probe.sh arniko /fixture' 2>&1 | tee -a "$LOG"
  return "${PIPESTATUS[0]}"
}

case_action() {
  say "action: scripts/action-run.sh, run in a container against a pull request fixture"
  local repo="$OUT/action-repo"
  rm -rf "$repo"
  mkdir -p "$repo"
  (
    cd "$repo" || exit 1
    git init -q .
    git config user.email action@example.com
    git config user.name action
    cp "$FIXTURE/app.js" app.js
    git add app.js
    git commit -qm "base"
    cp "$FIXTURE/leak.js" leak.js
    git add leak.js
    git commit -qm "add a credential"
  ) >/dev/null

  # `sh -c`, not `bash -c`: the node image's entrypoint prepends `node` when the
  # command it is handed is not on PATH, and bash is not installed until the step
  # below installs it.
  docker run --rm -v "$OUT:/artifacts:ro" -v "$repo:/repo" -v "$ROOT/scripts:/scripts:ro" \
    node:22-alpine sh -c '
      set -e
      apk add --no-cache git bash >/dev/null
      git config --global --add safe.directory /repo
      cd /artifacts
      npm install -g --no-audit --no-fund "./'"$TARBALL"'" >/dev/null
      cd /repo
      set +e
      INPUT_BASE=HEAD^ INPUT_HEAD=HEAD INPUT_FAIL_ON="reachable:critical,unknown:critical,present:critical" \
      INPUT_TOOLS=arniko-secrets INPUT_SARIF=/repo/arniko.sarif INPUT_SUMMARY=/repo/arniko-ci.json \
        INPUT_COMMENT=/repo/arniko-comment.md \
        bash /scripts/action-run.sh
      status=$?
      set -e
      echo "  action exit: $status"
      test "$status" -eq 1 || { echo "  FAIL  the action did not fail a commit that added a credential"; exit 1; }
      test -s /repo/arniko-ci.json || { echo "  FAIL  the action wrote no summary"; exit 1; }
      test -s /repo/arniko.sarif || { echo "  FAIL  the action wrote no SARIF"; exit 1; }
      echo "  ok    the action failed the change and wrote a summary and a SARIF"'. 2>&1 | tee -a "$LOG"
  return "${PIPESTATUS[0]}"
}

ensure_artifacts

for name in "${SELECTED[@]}"; do
  case "$name" in
    pins | npm | deb | rpm | brew | container | action) ;;
    *) echo "verify-install.sh: no case named $name" >&2; continue ;;
  esac
  say ""
  if "case_$name"; then
    say "PASS $name"
    PASSED+=("$name")
  else
    say "FAIL $name"
    FAILED+=("$name")
  fi
done

say ""
say "passed: ${PASSED[*]:-none}"
say "failed: ${FAILED[*]:-none}"
say "log: $LOG"
[ ${#FAILED[@]} -eq 0 ]
