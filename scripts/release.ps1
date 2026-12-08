# Publishes a new release: creates the tag v<version> and pushes it; GitHub Actions
# (.github/workflows/release.yml) then builds the Windows, Linux and macOS apps and attaches them to the release.
# This is the native PowerShell version of scripts/release.sh (no Git Bash needed) with the same options:
#
#   .\scripts\release.ps1 0.2.0            tag the current commit as v0.2.0 and push the tag
#   .\scripts\release.ps1 0.2.0 --bump     also write 0.2.0 into package.json, tauri.conf.json and Cargo.toml and
#                                          commit that first
#   .\scripts\release.ps1 0.2.0 --dry-run  a rehearsal (also --simulate): checks, the commits that would go out,
#                                          the version changes (--bump), a real `git push --dry-run`, the files
#                                          GitHub would build
#   .\scripts\release.ps1 0.2.0 --dry-run --build   ... and build the bundles for this system (npm run tauri build)
#   .\scripts\release.ps1 0.2.0 --sign     release, wait for GitHub to build it, then sign it with GPG
#                                          (SHA256SUMS + SHA256SUMS.asc + public key); for an existing release: only sign
#
# The release is created as a DRAFT: check the files and publish it on GitHub (Releases -> Edit -> Publish release).
# --sign needs gpg and gh (logged in); GPG_KEY=<fingerprint> picks the key, else your first secret key.
# If PowerShell refuses to run scripts: powershell -ExecutionPolicy Bypass -File scripts\release.ps1 0.2.0 --dry-run
# (or use scripts\release.cmd, which needs no policy change).
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

function Show-Usage {
    Get-Content $PSCommandPath | Select-Object -Skip 1 -First 17 | ForEach-Object { $_ -replace '^# ?', '' }
    exit 1
}
function Fail([string]$Message) { [Console]::Error.WriteLine("error: $Message"); exit 1 }
function Section([string]$Title) { Write-Host ""; Write-Host "== $Title" -ForegroundColor White }
function Has-Command([string]$Name) { [bool](Get-Command $Name -ErrorAction SilentlyContinue) }
# run a native command, capture its output as text, never throw on a non-zero exit
function Git { $out = & git @args 2>&1; $script:LastExit = $LASTEXITCODE; ($out | ForEach-Object { "$_" }) }

if ($args.Count -lt 1 -or $args[0].StartsWith('-')) { Show-Usage }
$Version = $args[0] -replace '^v', ''
$Bump = $false; $Dry = $false; $Build = $false; $Sign = $false
foreach ($a in $args | Select-Object -Skip 1) {
    switch ($a) {
        '--bump' { $Bump = $true }
        { $_ -in '--dry-run', '--simulate' } { $Dry = $true }
        '--build' { $Build = $true }
        '--sign' { $Sign = $true }
        default { Write-Host "Unknown option: $a"; Show-Usage }
    }
}
if ($Build -and -not $Dry) { Write-Host '--build only goes with --dry-run (a real release is built by GitHub)'; Show-Usage }

$Tag = "v$Version"
$Remote = if ($env:REMOTE) { $env:REMOTE } else { 'origin' }
function Run { if ($Dry) { Write-Host "[dry-run] $args" } else { & $args[0] @($args | Select-Object -Skip 1); if ($LASTEXITCODE -ne 0) { Fail "'$($args -join ' ')' failed" } } }

if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$') { Fail "'$Version' is not a version like 1.2.3 (or 1.2.3-beta.1)" }
Git rev-parse --git-dir | Out-Null; if ($LastExit -ne 0) { Fail 'not inside a git repository' }
$RemoteUrl = (Git remote get-url $Remote | Select-Object -First 1); if ($LastExit -ne 0) { Fail "no git remote '$Remote' (set REMOTE=...)" }
$Url = ($RemoteUrl -replace '^git@github.com:', 'https://github.com/') -replace '\.git$', ''
$Slug = $Url -replace '^https://github.com/', ''
$Name = 'Fluidity'

# ------------------------------------------------------------------ version files
function Set-Version([string]$Root) {
    foreach ($f in 'package.json', 'src-tauri/tauri.conf.json') {
        $p = Join-Path $Root $f
        $text = [IO.File]::ReadAllText($p)
        $text = [regex]::new('(?m)^(\s*"version":\s*)"[^"]*"').Replace($text, "`$1`"$Version`"", 1)
        [IO.File]::WriteAllText($p, $text)
    }
    $p = Join-Path $Root 'src-tauri/Cargo.toml'
    $text = [IO.File]::ReadAllText($p)
    [IO.File]::WriteAllText($p, [regex]::new('(?m)^version = ".*"\r?$').Replace($text, "version = `"$Version`"", 1))
}

# ------------------------------------------------------------------ signing (--sign)
function Get-Sha256Line([IO.FileInfo]$File) { "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 $File.FullName).Hash.ToLower(), $File.Name }
function Get-SigningKey {
    if (-not (Has-Command gpg)) { Fail '--sign needs gpg (Gpg4win, or the one in Git for Windows)' }
    $key = $env:GPG_KEY
    if (-not $key) {
        $key = (& gpg --list-secret-keys --with-colons 2>$null | Where-Object { $_ -like 'fpr:*' } | Select-Object -First 1) -split ':' | Select-Object -Index 9
    }
    if (-not $key) { Fail 'no GPG key - make one: gpg --full-generate-key (then publish its public key, e.g. on your GitHub profile)' }
    & gpg --list-secret-keys $key 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "GPG_KEY=$key is not one of your secret keys" }
    $key
}
function Sign-Folder([string]$Dir, [string]$Key) {
    Push-Location $Dir
    try {
        Remove-Item -Force -ErrorAction SilentlyContinue SHA256SUMS, SHA256SUMS.asc, fluidity-signing-key.asc
        $files = Get-ChildItem -File
        if (-not $files) { Fail "nothing to sign in $Dir" }
        $lines = $files | ForEach-Object { Get-Sha256Line $_ }
        [IO.File]::WriteAllText((Join-Path $Dir 'SHA256SUMS'), (($lines -join "`n") + "`n"))
        & gpg --batch --yes --armor --local-user $Key --output SHA256SUMS.asc --detach-sign SHA256SUMS
        & gpg --verify SHA256SUMS.asc SHA256SUMS 2>&1 | ForEach-Object { "    $_" }
        & gpg --armor --export $Key | Set-Content -Encoding ascii fluidity-signing-key.asc
        Write-Host "  SHA256SUMS ($($lines.Count) files):"
        $lines | ForEach-Object { "    $_" }
    } finally { Pop-Location }
}
function Show-VerifyHelp([string]$Key) {
    Write-Host 'To check a download (in the folder with it and the three files from the release):'
    Write-Host "  gpg --import fluidity-signing-key.asc   # once; compare the fingerprint with $Key"
    Write-Host '  gpg --verify SHA256SUMS.asc SHA256SUMS ; Get-FileHash <file> -Algorithm SHA256   # compare with SHA256SUMS'
}
function Sign-Release {
    if (-not (Has-Command gh)) { Fail '--sign needs the GitHub CLI gh (https://cli.github.com), logged in: gh auth login' }
    $key = Get-SigningKey
    $dir = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
    New-Item -ItemType Directory $dir | Out-Null
    try {
        $draft = & gh api "repos/$Slug/releases" --paginate --jq ".[] | select(.tag_name == `"$Tag`") | .draft" 2>$null | Select-Object -First 1
        if ($draft -eq 'true') { Fail "$Tag is still a draft - publish it at $Url/releases (Edit -> Publish release), then run: scripts\release.ps1 $Version --sign" }
        Write-Host "Downloading the files of $Tag from $Slug ..."
        & gh release download $Tag --repo $Slug --dir $dir
        if ($LASTEXITCODE -ne 0) { Fail "could not download release $Tag (is it built and published?)" }
        Write-Host "Signing with GPG key $key"
        Sign-Folder $dir $key
        & gh release upload $Tag --repo $Slug --clobber (Join-Path $dir 'SHA256SUMS') (Join-Path $dir 'SHA256SUMS.asc') (Join-Path $dir 'fluidity-signing-key.asc')
        Write-Host "Signed: SHA256SUMS, SHA256SUMS.asc and fluidity-signing-key.asc are on $Url/releases/tag/$Tag"
        Show-VerifyHelp $key
    } finally { Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue }
}

Git fetch --tags $Remote | Out-Null; if ($LastExit -ne 0) { Write-Host "warning: could not fetch tags from $Remote" }
Git rev-parse -q --verify "refs/tags/$Tag" | Out-Null
if ($LastExit -eq 0) {
    if ($Sign -and -not $Dry -and -not $Bump) { Sign-Release; exit 0 }
    if ($Sign -and $Dry) { Write-Host "$Tag exists: scripts\release.ps1 $Version --sign would sign it (GPG key $(Get-SigningKey))"; exit 0 }
    Fail "tag $Tag already exists (delete it first: git tag -d $Tag; git push $Remote :refs/tags/$Tag)"
}

$Latest = (Git tag --list 'v[0-9]*' --sort=-v:refname | Select-Object -First 1)
if ($Latest) {
    if ([version]($Version -replace '-.*$', '') -lt [version](($Latest -replace '^v', '') -replace '-.*$', '')) { Fail "$Tag is lower than the latest release $Latest" }
}
$Branch = (Git rev-parse --abbrev-ref HEAD | Select-Object -First 1)

# ------------------------------------------------------------------ the rehearsal (--dry-run / --simulate)
if ($Dry) {
    Section 'What would be released'
    $pre = if ($Version -match '-') { "  (a pre-release: it has a '-')" } else { '' }
    Write-Host "Tag:     $Tag$pre"
    Write-Host "Commit:  $(Git log -1 --format='%h %s (%an, %ar)')"
    Write-Host "Branch:  $Branch -> $Remote"
    if ($Latest) {
        $count = [int](Git rev-list --count "$Latest..HEAD" | Select-Object -First 1)
        Write-Host "Since ${Latest}: $count commit(s)"
        Git log --format='  %h %s' "$Latest..HEAD" | Select-Object -First 30
        if ($count -gt 30) { Write-Host "  ... and $($count - 30) more" }
    } else {
        Write-Host "No release yet - this would be the first. Commits in it: $(Git rev-list --count HEAD | Select-Object -First 1)"
        Git log --format='  %h %s' -n 10
    }
    $changed = @(Git status --porcelain).Count
    if ($changed -gt 0) { Write-Host "Not in it: $changed uncommitted file(s) - the tag points at the last commit (git status shows them)" }

    if ($Bump) {
        Section 'Version changes (--bump), not written'
        $dirty = (@(Git diff --name-only) + @(Git diff --cached --name-only)).Count
        if ($dirty -gt 0) { Write-Host '  x a real --bump would stop here: it needs a clean working tree (commit or stash first)' }
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
        New-Item -ItemType Directory (Join-Path $tmp 'src-tauri') | Out-Null
        Copy-Item package.json $tmp; Copy-Item src-tauri/tauri.conf.json, src-tauri/Cargo.toml (Join-Path $tmp 'src-tauri')
        Set-Version $tmp
        foreach ($f in 'package.json', 'src-tauri/tauri.conf.json', 'src-tauri/Cargo.toml') {
            $old = Select-String -Path $f -Pattern '^\s*"?version"?\s*[:=]' | Select-Object -First 1
            $new = Select-String -Path (Join-Path $tmp $f) -Pattern '^\s*"?version"?\s*[:=]' | Select-Object -First 1
            Write-Host "  $f"; Write-Host "    - $($old.Line.Trim())"; Write-Host "    + $($new.Line.Trim())"
        }
        Remove-Item -Recurse -Force $tmp
        Write-Host "(then: git commit -m `"Release $Tag`" and git push $Remote $Branch)"
    }

    Section 'Push check (git push --dry-run - logs in, compares, uploads nothing)'
    $pushOk = $true
    if ($Bump) { Git push --dry-run $Remote $Branch | ForEach-Object { "  $_" }; if ($LastExit -ne 0) { $pushOk = $false } }
    Git push --dry-run $Remote "HEAD:refs/tags/$Tag" | ForEach-Object { "  $_" }; if ($LastExit -ne 0) { $pushOk = $false }
    if ($pushOk) { Write-Host '  ok GitHub would accept the push' } else { Write-Host '  x the push would fail (see above)' }

    Section 'What GitHub Actions would build (.github/workflows/release.yml)'
    $file = "${Name}_$Version"
    '{0,-24} {1}' -f '1 Windows', "${file}_1-Windows_x64-setup.exe, ${file}_1-Windows_x64.msi"
    '{0,-24} {1}' -f '2 Linux (ubuntu-22.04)', "${file}_2-Linux_x64.AppImage, ${file}_2-Linux_x64.deb, ${file}_2-Linux_x64.rpm"
    '{0,-24} {1}' -f '3 macOS (Apple Silicon)', "${file}_3-macOS-Apple-Silicon.dmg (+ .app.tar.gz)"
    '{0,-24} {1}' -f '4 macOS (Intel)', "${file}_4-macOS-Intel.dmg (+ .app.tar.gz)"
    if ($Version -match '-' -and ($Version -replace '^[^-]*-', '') -notmatch '^[0-9]+$') {
        Write-Host "  x Windows: the .msi build fails with the label '-$($Version -replace '^[^-]*-', '')' - use a number (e.g. $($Version -replace '-.*$', '')-1)"
    }
    Write-Host "  It would be created as a DRAFT at $Url/releases - you publish it after checking the files"
    Write-Host "  Build progress: $Url/actions (about 15 minutes)"

    if ($Sign) {
        Section 'Signing check (--sign)'
        $key = Get-SigningKey
        Write-Host "  ok GPG key: $key"
        & gh auth status 2>$null | Out-Null
        if ((Has-Command gh) -and $LASTEXITCODE -eq 0) { Write-Host "  ok gh is logged in (it would download $Tag's files, then upload SHA256SUMS, SHA256SUMS.asc and the public key)" }
        else { Write-Host '  x gh is missing or not logged in (gh auth login) - --sign needs it' }
    }

    if ($Build) {
        Section 'Local build for this system (npm run tauri build)'
        & npm run tauri build
        if ($LASTEXITCODE -ne 0) { Fail 'the build failed' }
        Write-Host '  The bundles are in src-tauri/target/release/bundle/:'
        Get-ChildItem -Recurse -File src-tauri/target/release/bundle -Include *.AppImage, *.deb, *.rpm, *.dmg, *.msi, *.exe -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -gt (Get-Item package.json).LastWriteTime } | ForEach-Object { "    $($_.FullName)" }
    }
    Write-Host ''
    Write-Host '(dry run - nothing was written, committed, tagged or pushed)'
    exit 0
}

if ($Bump) {
    if ((@(Git diff --name-only) + @(Git diff --cached --name-only)).Count -gt 0) { Fail '--bump needs a clean working tree (commit or stash your changes first)' }
    Write-Host "Writing version $Version into package.json, src-tauri/tauri.conf.json, src-tauri/Cargo.toml"
    Set-Version (Get-Location).Path
    if (Has-Command cargo) { Push-Location src-tauri; & cargo update -p fluidity --offline 2>&1 | Out-Null; Pop-Location }
    Run git add package.json src-tauri/tauri.conf.json src-tauri/Cargo.toml src-tauri/Cargo.lock
    Run git commit -m "Release $Tag"
    Run git push $Remote $Branch
} elseif ((@(Git diff --name-only) + @(Git diff --cached --name-only)).Count -gt 0) {
    Write-Host 'note: you have uncommitted changes - they are NOT part of the release (the tag points at the last commit)'
}

Git merge-base --is-ancestor HEAD "$Remote/$Branch" | Out-Null
if ($LastExit -ne 0) { Write-Host "note: the current commit is not on $Remote/$Branch yet - the tag push uploads it too" }

Write-Host "Tagging $(Git rev-parse --short HEAD | Select-Object -First 1) on $Branch as $Tag"
Run git tag -a $Tag -m "$Name $Tag"
Run git push $Remote $Tag

Write-Host ''
Write-Host "Pushed $Tag. The apps are being built - follow it at:"
Write-Host "  $Url/actions"
Write-Host 'The release is a DRAFT: when the build is done, check it and publish it (Edit -> Publish release) at:'
Write-Host "  $Url/releases"

if ($Sign) {
    if (-not (Has-Command gh)) { Fail "--sign needs gh - sign later with: scripts\release.ps1 $Version --sign" }
    Write-Host ''; Write-Host "Waiting for GitHub to start building $Tag ..."
    $runId = $null
    for ($i = 0; $i -lt 60 -and -not $runId; $i++) {
        $runId = & gh run list --repo $Slug --workflow release.yml --limit 20 --json databaseId,headBranch --jq "map(select(.headBranch == `"$Tag`")) | .[0].databaseId // empty" 2>$null
        if (-not $runId) { Start-Sleep -Seconds 5 }
    }
    if (-not $runId) { Fail "no build of $Tag started - sign it once it is built: scripts\release.ps1 $Version --sign" }
    & gh run watch $runId --repo $Slug --exit-status --interval 30
    if ($LASTEXITCODE -ne 0) { Fail "the build failed ($Url/actions/runs/$runId) - nothing signed" }
    Sign-Release
}
