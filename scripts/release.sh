#!/usr/bin/env bash
# Publishes a new release: creates the tag v<version> and pushes it; GitHub Actions
# (.github/workflows/release.yml) then builds the Windows, Linux and macOS apps and attaches them to the release.
#
#   scripts/release.sh 0.2.0           tag the current commit as v0.2.0 and push the tag
#   scripts/release.sh 0.2.0 --bump    also write 0.2.0 into package.json, tauri.conf.json and Cargo.toml and
#                                       commit that first (as you — the commit is yours)
#   scripts/release.sh 0.2.0 --dry-run a rehearsal (also --simulate): every check, the commits that would go out,
#                                       the version changes (--bump) as a diff, a real `git push --dry-run` to GitHub
#                                       (login and remote checked, nothing uploaded) and the files GitHub would build
#   scripts/release.sh 0.2.0 --dry-run --build   … and build the bundles for this system locally (npm run tauri build)
#   scripts/release.sh 0.2.0 --sign    release, wait for GitHub to build it, then sign it (below); for a release
#                                       that already exists: only sign it (again)
#   Windows: the same in Git Bash, or scripts\release.cmd / scripts\release.ps1 0.2.0 --dry-run
#
# The built apps always get the version from the tag, with or without --bump.
# The release is created as a DRAFT: check the files and publish it on GitHub (Releases → Edit → Publish release).
# A release that is already published stays published.
# --sign: (publish the draft first) downloads the release's files, writes SHA256SUMS, signs it with your GPG key (SHA256SUMS.asc; the key
# stays on this computer — GPG_KEY=<fingerprint> picks one, else your default key) and uploads both with the public
# key. Needs gpg and gh (logged in). Windows apps stay unsigned (SmartScreen: More info → Run anyway); macOS apps
# are signed ad hoc (tauri.conf.json), not notarized.
set -euo pipefail

cd "$(dirname "$0")/.."

usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }

VERSION="${1:-}"
[[ -z "$VERSION" || "$VERSION" == -* ]] && usage
VERSION="${VERSION#v}"
shift
BUMP=0
DRY=0
BUILD=0
SIGN=0
for arg in "$@"; do
    case "$arg" in
        --bump) BUMP=1 ;;
        --dry-run | --simulate) DRY=1 ;;
        --build) BUILD=1 ;;
        --sign) SIGN=1 ;;
        *) echo "Unknown option: $arg"; usage ;;
    esac
done

[[ $BUILD == 1 && $DRY == 0 ]] && { echo "--build only goes with --dry-run (a real release is built by GitHub)"; usage; }
TAG="v$VERSION"
REMOTE="${REMOTE:-origin}"
run() { if [[ $DRY == 1 ]]; then echo "[dry-run] $*"; else "$@"; fi; }
fail() { echo "error: $*" >&2; exit 1; }

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "'$VERSION' is not a version like 1.2.3 (or 1.2.3-beta.1)"
git rev-parse --git-dir >/dev/null 2>&1 || fail "not inside a git repository"
git remote get-url "$REMOTE" >/dev/null 2>&1 || fail "no git remote '$REMOTE' (set REMOTE=…)"

URL="$(git remote get-url "$REMOTE" | sed -E 's#^git@github.com:#https://github.com/#; s#\.git$##')"
SLUG="${URL#https://github.com/}"

# ------------------------------------------------------------------ signing (--sign)
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
# the GPG key that signs: GPG_KEY, else the first secret key
signing_key() {
    command -v gpg >/dev/null || fail "--sign needs gpg (Linux: your package manager; Windows: Git Bash has it; macOS: brew install gnupg)"
    local key="${GPG_KEY:-}"
    [[ -z "$key" ]] && key="$(gpg --list-secret-keys --with-colons 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')"
    [[ -n "$key" ]] || fail "no GPG key — make one: gpg --full-generate-key (then publish its public key, e.g. on your GitHub profile)"
    gpg --list-secret-keys "$key" >/dev/null 2>&1 || fail "GPG_KEY=$key is not one of your secret keys"
    echo "$key"
}
# SHA256SUMS of the files in folder $1, signed (SHA256SUMS.asc) and checked; the public key next to them
sign_folder() {
    local dir="$1" key="$2"
    (
        cd "$dir"
        rm -f SHA256SUMS SHA256SUMS.asc fluidity-signing-key.asc
        local files=()
        for f in *; do [[ -f "$f" ]] && files+=("$f"); done
        [[ ${#files[@]} -gt 0 ]] || fail "nothing to sign in $dir"
        sha256 "${files[@]}" > SHA256SUMS
        gpg --batch --yes --armor --local-user "$key" --output SHA256SUMS.asc --detach-sign SHA256SUMS
        gpg --verify SHA256SUMS.asc SHA256SUMS 2>&1 | sed 's/^/    /'
        gpg --armor --export "$key" > fluidity-signing-key.asc
        echo "  SHA256SUMS ($(wc -l < SHA256SUMS | tr -d ' ') files):"
        sed 's/^/    /' SHA256SUMS
    )
}
verify_help() {
    echo "To check a download (in the folder with it and the three files from the release):"
    echo "  gpg --import fluidity-signing-key.asc   # once; compare the fingerprint with $1"
    echo "  gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum --ignore-missing -c SHA256SUMS"
}
# signs the published release $TAG: downloads its files, uploads SHA256SUMS, SHA256SUMS.asc and the public key
sign_release() {
    command -v gh >/dev/null || fail "--sign needs the GitHub CLI gh (https://cli.github.com), logged in: gh auth login"
    local key dir
    key="$(signing_key)"
    dir="$(mktemp -d)"
    if [[ "$(gh api "repos/$SLUG/releases" --paginate --jq ".[] | select(.tag_name == \"$TAG\") | .draft" 2>/dev/null | head -n1)" == "true" ]]; then
        fail "$TAG is still a draft — publish it at $URL/releases (Edit → Publish release), then run: scripts/release.sh $VERSION --sign"
    fi
    echo "Downloading the files of $TAG from $SLUG …"
    gh release download "$TAG" --repo "$SLUG" --dir "$dir" || { rm -rf "$dir"; fail "could not download release $TAG (is it built and published?)"; }
    echo "Signing with GPG key $key"
    sign_folder "$dir" "$key"
    gh release upload "$TAG" --repo "$SLUG" --clobber "$dir/SHA256SUMS" "$dir/SHA256SUMS.asc" "$dir/fluidity-signing-key.asc"
    rm -rf "$dir"
    echo "Signed: SHA256SUMS, SHA256SUMS.asc and fluidity-signing-key.asc are on $URL/releases/tag/$TAG"
    verify_help "$key"
}

git fetch --tags "$REMOTE" >/dev/null 2>&1 || echo "warning: could not fetch tags from $REMOTE"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
    # an existing release: --sign signs it (again)
    if [[ $SIGN == 1 && $DRY == 0 && $BUMP == 0 ]]; then
        sign_release
        exit 0
    fi
    [[ $SIGN == 1 && $DRY == 1 ]] && { echo "$TAG exists: scripts/release.sh $VERSION --sign would sign it (GPG key $(signing_key))"; exit 0; }
    fail "tag $TAG already exists (delete it first: git tag -d $TAG && git push $REMOTE :refs/tags/$TAG)"
fi

# the newest existing version tag, to warn about going backwards
LATEST="$(git tag --list 'v[0-9]*' --sort=-v:refname | head -n1 || true)"
if [[ -n "$LATEST" ]]; then
    HIGHER="$(printf '%s\n%s\n' "${LATEST#v}" "$VERSION" | sort -V | tail -n1)"
    [[ "$HIGHER" == "$VERSION" ]] || fail "$TAG is lower than the latest release $LATEST"
fi

BRANCH="$(git rev-parse --abbrev-ref HEAD)"

# ------------------------------------------------------------------ the rehearsal (--dry-run / --simulate)
if [[ $DRY == 1 ]]; then
    section() { printf '\n\033[1m== %s\033[0m\n' "$1"; }
    section "What would be released"
    echo "Tag:     $TAG$( [[ "$VERSION" == *-* ]] && echo "  (a pre-release: it has a '-')" )"
    echo "Commit:  $(git log -1 --format='%h %s (%an, %ar)')"
    echo "Branch:  $BRANCH → $REMOTE"
    if [[ -n "$LATEST" ]]; then
        COUNT="$(git rev-list --count "$LATEST"..HEAD)"
        echo "Since $LATEST: $COUNT commit(s)"
        git log --format='  %h %s' "$LATEST"..HEAD | head -n 30
        [[ "$COUNT" -gt 30 ]] && echo "  … and $((COUNT - 30)) more"
    else
        echo "No release yet — this would be the first. Commits in it: $(git rev-list --count HEAD)"
        git log --format='  %h %s' -n 10
    fi
    CHANGED="$(git status --porcelain | wc -l | tr -d ' ')"
    [[ "$CHANGED" != 0 ]] && echo "Not in it: $CHANGED uncommitted file(s) — the tag points at the last commit (git status shows them)"

    if [[ $BUMP == 1 ]]; then
        section "Version changes (--bump), not written"
        git diff --quiet && git diff --cached --quiet || echo "  ✗ a real --bump would stop here: it needs a clean working tree (commit or stash first)"
        TMP="$(mktemp -d)"
        trap 'rm -rf "$TMP"' EXIT
        mkdir -p "$TMP/src-tauri"
        cp package.json "$TMP/"; cp src-tauri/tauri.conf.json src-tauri/Cargo.toml "$TMP/src-tauri/"
        (cd "$TMP" && VERSION="$VERSION" node -e '
            const fs = require("fs");
            const v = process.env.VERSION;
            for (const f of ["package.json", "src-tauri/tauri.conf.json"]) {
                const j = JSON.parse(fs.readFileSync(f, "utf8"));
                j.version = v;
                fs.writeFileSync(f, JSON.stringify(j, null, 2) + "\n");
            }
            const cargo = "src-tauri/Cargo.toml";
            fs.writeFileSync(cargo, fs.readFileSync(cargo, "utf8").replace(/^version = ".*"$/m, `version = "${v}"`));
        ')
        for f in package.json src-tauri/tauri.conf.json src-tauri/Cargo.toml; do
            diff -u --label "a/$f" --label "b/$f" "$f" "$TMP/$f" || true
        done
        echo "(then: git commit -m \"Release $TAG\" and git push $REMOTE $BRANCH)"
    fi

    section "Push check (git push --dry-run — logs in, compares, uploads nothing)"
    PUSH_OK=1
    if [[ $BUMP == 1 ]]; then
        git push --dry-run "$REMOTE" "$BRANCH" 2>&1 | sed 's/^/  /' || PUSH_OK=0
    fi
    git push --dry-run "$REMOTE" "HEAD:refs/tags/$TAG" 2>&1 | sed 's/^/  /' || PUSH_OK=0
    [[ $PUSH_OK == 1 ]] && echo "  ✓ GitHub would accept the push" || echo "  ✗ the push would fail (see above)"

    section "What GitHub Actions would build (.github/workflows/release.yml)"
    # the file names (assetNamePattern in the workflow): sorted by system on the release page
    FILE="Fluidity_${VERSION}"
    printf '  %-24s %s\n' "1 Windows" "${FILE}_1-Windows_x64-setup.exe, ${FILE}_1-Windows_x64.msi"
    printf '  %-24s %s\n' "2 Linux (ubuntu-22.04)" "${FILE}_2-Linux_x64.AppImage, ${FILE}_2-Linux_x64.deb, ${FILE}_2-Linux_x64.rpm"
    printf '  %-24s %s\n' "3 macOS (Apple Silicon)" "${FILE}_3-macOS-Apple-Silicon.dmg (+ .app.tar.gz)"
    printf '  %-24s %s\n' "4 macOS (Intel)" "${FILE}_4-macOS-Intel.dmg (+ .app.tar.gz)"
    echo "  Release name: Fluidity $TAG$( [[ "$VERSION" == *-* ]] && echo " (pre-release)" )"
    # the Windows .msi (WiX) accepts only a numeric pre-release label (0.2.0-1, not 0.2.0-beta.1)
    if [[ "$VERSION" == *-* && ! "${VERSION#*-}" =~ ^[0-9]+$ ]]; then
        echo "  ✗ Windows: the .msi build fails with the label '-${VERSION#*-}' — use a number (e.g. ${VERSION%%-*}-1)"
    fi
    echo "  It would be created as a DRAFT at $URL/releases — you publish it after checking the files"
    echo "  Build progress: $URL/actions (about 15 minutes)"
    echo "  Signing: Windows unsigned; macOS ad hoc (not notarized)$( [[ $SIGN == 1 ]] && echo "; SHA256SUMS + GPG signature after the build (--sign)" || echo "; add --sign for SHA256SUMS + a GPG signature" )"

    if [[ $SIGN == 1 ]]; then
        section "Signing check (--sign)"
        KEY="$(signing_key)"
        echo "  ✓ GPG key: $(gpg --list-secret-keys --with-colons "$KEY" | awk -F: '$1 == "uid" { print $10; exit }') ($KEY)"
        if command -v gh >/dev/null && gh auth status >/dev/null 2>&1; then echo "  ✓ gh is logged in (it would download $TAG's files, then upload SHA256SUMS, SHA256SUMS.asc and the public key)"
        else echo "  ✗ gh is missing or not logged in (gh auth login) — --sign needs it"; fi
    fi

    if [[ $BUILD == 1 ]]; then
        section "Local build for this system (npm run tauri build)"
        npm run tauri build
        echo "  The bundles are in src-tauri/target/release/bundle/:"
        find src-tauri/target/release/bundle -maxdepth 2 -type f \( -name '*.AppImage' -o -name '*.deb' -o -name '*.rpm' -o -name '*.dmg' -o -name '*.msi' -o -name '*.exe' \) -newer package.json 2>/dev/null | sed 's/^/    /'
        if [[ $SIGN == 1 ]]; then
            section "Signing the local bundles (a rehearsal in a temporary folder, nothing uploaded)"
            TMP_SIGN="$(mktemp -d)"
            find src-tauri/target/release/bundle -maxdepth 2 -type f \( -name '*.AppImage' -o -name '*.deb' -o -name '*.rpm' -o -name '*.dmg' -o -name '*.msi' -o -name '*.exe' \) -newer package.json -exec cp {} "$TMP_SIGN/" \;
            sign_folder "$TMP_SIGN" "$KEY"
            rm -rf "$TMP_SIGN"
        fi
    fi
    echo
    echo "(dry run — nothing was written, committed, tagged or pushed)"
    exit 0
fi

if [[ $BUMP == 1 ]]; then
    git diff --quiet && git diff --cached --quiet || fail "--bump needs a clean working tree (commit or stash your changes first)"
    echo "Writing version $VERSION into package.json, src-tauri/tauri.conf.json, src-tauri/Cargo.toml"
    if [[ $DRY == 0 ]]; then
        VERSION="$VERSION" node -e '
            const fs = require("fs");
            const v = process.env.VERSION;
            for (const f of ["package.json", "src-tauri/tauri.conf.json"]) {
                const j = JSON.parse(fs.readFileSync(f, "utf8"));
                j.version = v;
                fs.writeFileSync(f, JSON.stringify(j, null, 2) + "\n");
            }
            const cargo = "src-tauri/Cargo.toml";
            fs.writeFileSync(cargo, fs.readFileSync(cargo, "utf8").replace(/^version = ".*"$/m, `version = "${v}"`));
        '
        # keep Cargo.lock in step when cargo is available
        if command -v cargo >/dev/null; then (cd src-tauri && cargo update -p fluidity --offline >/dev/null 2>&1 || true); fi
    fi
    run git add package.json src-tauri/tauri.conf.json src-tauri/Cargo.toml src-tauri/Cargo.lock
    run git commit -m "Release $TAG"
    run git push "$REMOTE" "$BRANCH"
elif ! git diff --quiet || ! git diff --cached --quiet; then
    echo "note: you have uncommitted changes — they are NOT part of the release (the tag points at the last commit)"
fi

git merge-base --is-ancestor HEAD "$REMOTE/$BRANCH" 2>/dev/null \
    || echo "note: the current commit is not on $REMOTE/$BRANCH yet — the tag push uploads it too"

echo "Tagging $(git rev-parse --short HEAD) on $BRANCH as $TAG"
run git tag -a "$TAG" -m "Fluidity $TAG"
run git push "$REMOTE" "$TAG"

echo
[[ $DRY == 1 ]] && { echo "(dry run — nothing was tagged or pushed)"; exit 0; }
echo "Pushed $TAG. The apps are being built — follow it at:"
echo "  $URL/actions"
echo "The release is a DRAFT: when the build is done, check it and publish it (Edit → Publish release) at:"
echo "  $URL/releases"

if [[ $SIGN == 1 ]]; then
    # wait for the build of this tag, then sign what it published
    command -v gh >/dev/null || fail "--sign needs gh — sign later with: scripts/release.sh $VERSION --sign"
    echo
    echo "Waiting for GitHub to start building $TAG …"
    RUN=""
    for _ in $(seq 1 60); do
        RUN="$(gh run list --repo "$SLUG" --workflow release.yml --limit 20 --json databaseId,headBranch \
            --jq "map(select(.headBranch == \"$TAG\")) | .[0].databaseId // empty" 2>/dev/null || true)"
        [[ -n "$RUN" ]] && break
        sleep 5
    done
    [[ -n "$RUN" ]] || fail "no build of $TAG started — sign it once it is built: scripts/release.sh $VERSION --sign"
    gh run watch "$RUN" --repo "$SLUG" --exit-status --interval 30 || fail "the build failed ($URL/actions/runs/$RUN) — nothing signed"
    sign_release
fi
