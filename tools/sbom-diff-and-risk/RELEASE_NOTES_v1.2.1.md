# sbom-diff-and-risk v1.2.1

The `compare` command now checks all requested report paths before enrichment or writing. In v1.2.0, a report could replace an input file, the policy or an earlier report. [#125](https://github.com/stacknil/scientific-computing-toolkit/pull/125) fixes this for JSON, Markdown, summary JSON, policy JSON and SARIF.

Give each report a distinct destination in a stable directory. A conflict returns exit code 2 and leaves existing files untouched. Reusing an existing report on a later run is still supported. Keep the directory and its links unchanged while the command runs.

For valid destinations, CLI options, report schemas and policy decisions are unchanged. The SARIF driver identifies the tool as 1.2.1. The bundled requirements example now uses urllib3 2.8.0.

Download the wheel or source archive from this GitHub release. See the [verification guide](https://github.com/stacknil/scientific-computing-toolkit/blob/v1.2.1/tools/sbom-diff-and-risk/docs/verification.md) for the checksum and build provenance checks.
