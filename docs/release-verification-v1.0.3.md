# v1.0.3 release and refresh verification

Verified on 2026-12-22 against GitHub Actions, GitHub Releases and public GHCR manifests.

## Source and automation

- Existing tag `v1.0.3` points to `635b94a2cc67692f93b1394249913999e55c155d`.
- [Exact-commit push CI](https://github.com/alaub81/portwatcher/actions/runs/50997745521) succeeded, including `CI required` and both native platform jobs.
- Release automation at `08c79504a20449723ba06bdb530e1d9934269203` was checked independently by [its CI](https://github.com/alaub81/portwatcher/actions/runs/51033156622).
- The release tag was not moved while automation compatibility fixes were applied.

## Successful publication

[Release run](https://github.com/alaub81/portwatcher/actions/runs/51033265210) completed successfully.
[GitHub release](https://github.com/alaub81/portwatcher/releases/tag/v1.0.3) is published, stable and marked Latest.

Smoke tests, Trivy gates, CycloneDX SBOMs and checked/publication receipts exist for
both `linux/amd64` and `linux/arm64`. Public registry manifests were independently
compared with the checked receipts. `1.0.3`, `1.0`, `1` and `latest` all matched.

Release Notes contain all nine non-merge commits since reachable `v1.0.2`,
the actual initial manifest digest, both architectures, versioned guides and
explicit configuration, port, Compose-filename and volume-preservation migration notes.

## Successful refresh

[Refresh run](https://github.com/alaub81/portwatcher/actions/runs/51034339918) completed successfully.
Manual dispatch left `release_tag` empty and enabled `refresh`, exercising selection
of the newest stable tag. The plan selected only `v1.0.3`, retained the same source
and exact-commit CI approval, and chose `mode=build` with `refresh=true`.

Logs confirm `--pull --no-cache`, fresh apt/pip installation and passed container
tests for both platforms. New scans/SBOMs and publication receipts were produced.
The new multiarch digest and every alias were independently checked against those
receipts. The GitHub release ID, original publication time and complete Notes body
were preserved; the Notes job was correctly skipped.

## Registry evidence

Repository: `ghcr.io/alaub81/portwatcher`.

| Publication | Index digest |
| --- | --- |
| Initial release | `sha256:bc5c33e6cea081712b3784036943576fc814e0028e65357cf6c08070253c575d` |
| After refresh | `sha256:026b896f525fe31086730775fe64c3905ca730a7983e0f90391a7e9afddf344e` |

| Platform | Initial manifest | Refreshed manifest |
| --- | --- | --- |
| linux/amd64 | `sha256:1a86262a1d85781dddec65b28463f76a772899a6f30b5feffae1af33a8b72fb9` | `sha256:a7c6bb4c3684e8151d24db3bdcbd12b15c941624b0c678130293f35befbd599b` |
| linux/arm64 | `sha256:c5894683586f519093106cc201cd66b64e97e19c611bbb54ace374c5b0f68533` | `sha256:9542a897297763068e1c081121a6bc0e5a7e1b540e601f468ca7ee2abaa15b25` |

The version tag remains stable while package refresh changes image digests.
Original Release Notes intentionally retain the initial digest; current digests
are recorded here and in the refresh publication receipt. Actions evidence is
retained for seven days. Both artifacts were downloaded and their checksums verified.

## Runner compatibility corrections

The first attempts blocked publication before any version aliases were moved.
The smoke test now checks actual `EROFS` write denial instead of unreliable
emulated `statvfs` flags, while preserving UID/GID, capability and NoNewPrivs checks.
The release runner enables the containerd image store and explicitly exports OCI
manifests, retaining digest identity and allowing annotated OCI release indexes.

This record closes the production release/refresh verification gap. It does not
claim completion of the separate PR-path, scheduled Security or remaining alert
assessment work in the repository-standard audit.
