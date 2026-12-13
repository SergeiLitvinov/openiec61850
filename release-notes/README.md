# Release notes

Standard baseline: not applicable (release documentation).

Only the v0.0.2 evaluation release may use an unsigned annotated tag. GitHub must report the signature as absent. Invalid signatures block publication. All other versions require a verified signature. The remaining release checks apply to every version.

Add one reviewed file named after each signed annotated tag, for example `v1.0.0.md`. The release
workflow refuses publication without the matching file. Include compatibility and standards
baseline changes, verification and interoperability limits, security changes, known limitations,
support dates, and links to `SECURITY.md` and `docs/DEVELOPMENT.md`.

Start with `# vX.Y.Z` and use the headings `## Compatibility and standards`,
`## Verification`, `## Security`, `## Limitations`, and `## Support`. Add links
to `[Security policy](../SECURITY.md)` and
`[Release procedure](../docs/DEVELOPMENT.md)`. Use `Security support through: YYYY-MM-DD`
in the Support section for stable releases starting at 1.0.0. For earlier or
prerelease versions, state the actual support terms, including when none apply.
