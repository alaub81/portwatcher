# Releases, refresh and updates

## Supported release profile

Portwatcher publishes one image, `ghcr.io/alaub81/portwatcher`, with Linux amd64
and arm64 variants. Release source tags must be existing stable SemVer tags
`vMAJOR.MINOR.PATCH`, with no leading zeroes, suffixes or prerelease markers.
The workflow never creates Git tags. All release and refresh runs share one
concurrency group; a running publication is not cancelled by a newer run.

`.github/workflows/release.yml` uses the automation at its immutable workflow
commit independently of the selected application commit. Current automation can
therefore build historical root-level Dockerfiles as well as
`resources/portwatcher/Dockerfile`. The selected source is always checked out by
its approved commit SHA, not a mutable branch/tag name. Historical tags must
still pass the same CI, smoke and scan policy. Missing qualifying CI or a real
historical runtime defect blocks the release; there is no bypass.

CI tests both architectures on native runners. The release job keeps both local
images together on an amd64 runner and uses QEMU for arm64 execution, preserving
the test-to-publication identity without moving untrusted archives between jobs.
This permitted emulation profile is functional validation, not a native performance
claim. It complements rather than replaces the exact-commit native CI checks.
The release runner explicitly enables Docker's containerd image store and loads
OCI platform manifests. This preserves the checked manifest digests and supports
the annotated OCI index used for release identity; the classic Docker image store
cannot provide that publication profile. Smoke tests require an actual write to
the application directory to fail with `EROFS`, avoiding unreliable emulated
`statvfs` flags while retaining the read-only filesystem requirement.

## Exact-commit CI approval

Before any release build or reuse pull, the planner reads the active `ci.yml`
workflow's runs for the exact tag commit. Only push CI from this repository's
default branch and the expected workflow ID is trusted. The newest run number
and rerun attempt wins. PR checks, another branch/commit/repository, an older
successful attempt, malformed API responses and a disabled CI workflow cannot
approve the release. The successful attempt must also contain exactly one
successful `CI required` aggregate job. Historical syntax-only CI runs without
that aggregate do not qualify.

A missing, queued or running CI run is polled every 30 seconds for up to 45
minutes. The planning job allows 55 minutes including setup. A completed result
other than success, an API failure or expiry of the budget blocks immediately.
Thus a tag pushed with its commit can wait for that commit's CI automatically.
Before release work and again before publication, a moved remote tag or a newer
pending/failed CI attempt blocks work. These rechecks do not start a second wait
budget; retry once the new attempt succeeds.

The same approval applies to tag pushes, manual retries and weekly refreshs.
A green old PR run never replaces the merge commit's own default-branch CI.

## Build, scan and digest publication

For a normal release, the planner first checks whether that exact release already
has a verified published index (for example after a notes failure). Otherwise it
compares the selected commit with its numerically highest reachable older stable
tag. If no image-affecting inputs changed, it can reuse the previous release's
verified immutable index. Missing or legacy images without release-commit proof
are rebuilt. Registry authentication, network and malformed-data errors are fatal,
not evidence that an image is missing.

Every actual build uses `pull: true` and `no-cache: true`, so apt and pip run again
even if the base digest did not change. Both architecture images are loaded once,
smoke-tested by immutable local identity, scanned with the shared
[Trivy policy](security-scans.md#vulnerability-policy), and given a CycloneDX SBOM.
Reused images receive fresh smoke tests, scans and inventories as well.

Only after both variants pass is `checked-images.json` written. Publication
rechecks those identities, pushes unique `checked-<run>-<attempt>-<arch>` staging
tags and verifies the registry's manifest/config against the checked identity.
A registry rewrite or incomplete variant blocks stable aliases. No build occurs
between the passing scan and push. A candidate multiarch index must contain
exactly the two checked platform digests before public release tags move.

Stable image aliases omit the Git tag's `v`: `1.2.3`, eligible `1.2`, eligible `1`,
and eligible `latest`. Eligibility is recomputed from remote stable tags directly
before publication. Older patch/minor releases cannot reset aliases for newer
versions. Every alias is read back and must equal the verified index digest.
Registry tag updates are not an atomic multi-tag transaction; an API/network
failure after some tags move fails the run and creates no success receipt or
GitHub release. A retry revalidates the images and repairs the intended aliases.

The index carries OCI source/revision/version metadata and explicit selected-tag
and commit annotations. Reused platform manifests retain their original build
labels; the release index records the new logical release commit. Staging tags
are not release aliases and may remain in GHCR for later retention management.

Complete JSON/SARIF, gate copies, CycloneDX inventories, exact-source CI/image
receipts and `published.json` are retained as Actions artifacts for seven days,
including available evidence after failures. These are provenance evidence, not
signed SLSA attestations. BuildKit registry SBOM/provenance manifests are disabled
for this load/test/push path because they would not survive it as verified runtime
variants. Signed in-registry attestations are a future extension; SBOMs and source
receipts are deliberately provided now instead of asserting unsupported retention.

## Release and refresh operations

| Trigger | Selected version | Build policy | GitHub announcement |
| --- | --- | --- | --- |
| Stable tag push | That existing tag | Build or verified digest reuse | Create after complete publication; preserve existing release/draft |
| Manual, tag supplied, refresh false | That stable tag | Retry/reuse first | Create missing notes after successful publication |
| Manual, tag supplied, refresh true | That stable tag, including older versions | Force a fresh package build | No new announcement or edits to old notes |
| Manual, tag empty | Numerically latest stable tag | Force a fresh package build | No new announcement |
| Tuesday 01:00 UTC | Numerically latest stable tag only | Force a fresh package build | No new announcement |

Scheduled selection ignores prereleases, malformed tags, creation dates and any
manual inputs. With no valid stable tag, no image is built or published. Manual
runs must use the default-branch workflow; select an older version through the
`release_tag` input. The old `rebuild_tags`/`num_tags` controls have been replaced
by explicit `release_tag` and `refresh`, preventing scheduled multi-version refresh.

After merging the migration and obtaining exact-commit CI, an operator can use
the GitHub Actions UI or these commands. They trigger external workflows; review
the selected tag before running them:

```bash
# Retry an existing tag, including missing initial release notes.
gh workflow run release.yml --ref main -f release_tag=v1.0.2 -f refresh=false
# Intentionally refresh packages in an older stable release.
gh workflow run release.yml --ref main -f release_tag=v1.0.1 -f refresh=true
# Refresh only the latest stable release.
gh workflow run release.yml --ref main
```

Replace `main` if the repository's default branch changes. These examples do not
waive the exact-commit CI requirement for existing tags. The first rollout needs
a successful default-branch CI run on the intended release commit.

## Release notes and retries

Only the final notes job receives `contents: write`; build/scan jobs do not.
It downloads the current run's publication receipts, requires both architectures,
rechecks remote tag/CI/image identity and prepares English notes from reachable
non-merge commits. Direct commits are included, titles are escaped as text, and
notes include commit/compare links, exact image version/index digest, platforms,
versioned installation/build/update guidance and relevant migration notes from
`docs/release-notes.md` at that tag. Update that file when behavior or configuration
changes; a generated commit list does not replace a migration explanation.

A GitHub release is created only after complete image publication, using
`gh release create --verify-tag --notes-file`. Existing releases, drafts and manual
text remain untouched. Only the newest stable tag may become GitHub Latest.
API/authentication/network errors fail instead of being interpreted as absence.
Refreshs do not overwrite original notes with later rebuild digests; those belong
to the new run's publication receipt. Artifacts have attempt-specific names;
rerunning a notes job downloads the producing image job's original artifact,
without overwriting earlier evidence or rebuilding images. If notes fail after images succeed, retry
with the same tag and `refresh=false`; verified target digests are reused without
a rebuild, then tested/scanned again before publication and notes creation.

For an offline local preview on an existing tag, supply a digest explicitly:

```bash
.lint-venv/bin/python -m tools.create_release_notes --tag v1.0.2 --preview-digest sha256:0000000000000000000000000000000000000000000000000000000000000000 --output /tmp/portwatcher-notes-preview.md
```

The all-zero digest is a preview placeholder. Preview output is marked unverified
and cannot be published with this mode. Real publication requires matching scan
and publication receipts. Older tags link only to files present in their tree.

## Updating an installation

Image publication never updates running installations. Before updating, save
`.env`, `portwatcher.env`, `geoipupdate.env` with their restricted permissions, note
the Compose project name and deployed image digest, and review migration notes.
The `geoip-db` volume contains refreshable MaxMind databases; keep it during normal
updates so the updater does not need to repopulate it. If backing it up, quiesce
the updater while copying it and preserve file ownership. Do not copy secrets into
an image or commit them to Git.

From the same checkout/project directory, with existing env files retained:

```bash
docker compose pull
docker compose up -d
docker compose ps
docker compose logs --tail 50 portwatcher
```

Expect both services to be healthy and Portwatcher to log its listening address.
For rollback, restore compatible configuration and select the previously recorded
image digest (for example in a Compose override) before recreating the service.
Keep the same project/volume names. MaxMind credentials and network access remain
required when the updater needs to redownload databases.

## Validation and GitHub rollout

`tests/test-check.sh` covers CI wait behavior with a fake clock, API failures,
stable ordering/reachable predecessors, legacy paths, reuse decisions, image
identity/config/manifest mismatches, complete architecture receipts, aliases,
notes escaping and existing release/draft preservation.

`tests/release-check.sh` is a separate integration test: it builds both platforms,
runs the real smoke/Trivy/SBOM path, publishes to a temporary loopback registry and
verifies digest-preserving reuse/republication. It needs the pinned Trivy and a
Docker engine whose daemon and CLI can reach the same localhost host-network
registry (Linux Docker or Docker Desktop with host networking already enabled).
It uses `registry:2.8.3`, no GitHub/GHCR credentials or persistent production volumes,
and cleans up its own containers, test image tags and anonymous registry storage.
Build caches and downloaded public helper images remain available.

Before the first real release, verify default-branch CI, GHCR read/write access,
workflow artifact downloads, optional Code Scanning and actual notes creation on
GitHub. The local integration test writes only to its temporary registry, not to
GHCR or GitHub. Branch-protection requirements remain explicitly deferred.

Technical references: [GitHub workflow runs](https://docs.github.com/en/rest/actions/workflow-runs),
[Docker manifest composition](https://docs.docker.com/reference/cli/docker/buildx/imagetools/create/),
and [GitHub release creation](https://cli.github.com/manual/gh_release_create).
