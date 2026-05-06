# Release Guide

ValkyrieJwt publishes multiple artifacts from the same repository:

- NuGet package: `ValkyrieJwt`
- NuGet package: `ValkyrieJwt.Redis`
- NuGet package: `ValkyrieJwt.Mongo`
- npm TypeScript/Node runtime package: `valkyrie-jwt`

## One-time setup

Add these GitHub repository secrets:

- `NUGET_API_KEY`
- `NODE_AUTH_TOKEN`

The npm package uses provenance, so the release workflow needs `id-token: write` permission. That permission is already declared in `.github/workflows/release.yml`.

## Publish from a tag

```bash
git tag v0.1.0
git push origin v0.1.0
```

The workflow strips the leading `v` and publishes version `0.1.0` to NuGet and npm.

## Publish manually

Run the `release` workflow from GitHub Actions and provide a version without the leading `v`, for example `0.1.0`.

## Versioning notes

- Keep NuGet and npm versions aligned.
- Keep the C# <-> TypeScript interoperability tests green before publishing.
- Prefer patch releases for fixes, minor releases for new public APIs and major releases for breaking changes.
- Update the README when workflows, secrets or package behavior change.
