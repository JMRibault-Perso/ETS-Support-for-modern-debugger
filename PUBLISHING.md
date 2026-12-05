# Public release checklist

## GitHub

The `v0.2.2` release is published with the tested VSIX:

<https://github.com/JMRibault-Perso/ETS-Support-for-modern-debugger/releases/tag/v0.2.2>

Before another release:

1. Run the native, Python, and extension tests.
2. Build the VSIX with `npm run package`.
3. Record its SHA256 checksum.
4. Update `vscode-extension/CHANGELOG.md`.
5. Tag a new version and attach the VSIX to the GitHub release.
6. Never attach vendor DLLs, ETS SDK files, target executables, proprietary
   source, credentials, or machine configuration.

## VS Code Marketplace

1. Create a Marketplace publisher at
   <https://marketplace.visualstudio.com/manage>.
2. Review and accept the publisher terms.
3. Choose and reserve a publisher ID. Recommended: `JMRibault-Perso`, if
   available and acceptable to Marketplace.
4. Replace the `publisher` field in `vscode-extension/package.json` with that
   exact ID.
5. Rebuild and test the VSIX.
6. Upload the VSIX from the publisher management page for the first release.
7. For later GitHub Actions releases, configure Marketplace Trusted Publishing
   with the GitHub repository and exact workflow file, then publish with
   `npx @vscode/vsce publish --oidc`.

The publisher ID is a permanent namespace. Do not pick a temporary test ID.

## Open VSX

1. Create or sign in with a GitHub/Eclipse account at <https://open-vsx.org>.
2. Link the accounts and review/sign the Publisher Agreement.
3. Create or claim the namespace. Prefer the same ID as Marketplace when
   available: `JMRibault-Perso`.
4. Generate an access token and keep it only in a secret store.
5. Publish the VSIX with `npx ovsx publish <file.vsix> -p <token>`.
6. Claim/verify the namespace separately if registry staff require it.

## Release presentation

- Use the original extension icon and a 1280x640 social preview.
- Show one short screenshot or GIF of source breakpoints, stack, and locals.
- State that vendor DLLs are not bundled.
- State that this is an independent project, not affiliated with or endorsed
  by the former/current owners of Phar Lap, ETS, or related products.
- Link to the MIT license and the limitations section.
- Do not imply support for machinery or safety-critical operation.

## Suggested repository topics

`vscode-extension`, `dos`, `retrocomputing`, `embedded-systems`,
`legacy-software`, `debug-adapter`, `phar-lap`, `ets`
