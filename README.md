# Open Source Checker

A small Windows app that tells you whether the open source projects you use have new versions or known security issues.

## Install

1. Download `OpenSourceChecker.exe` from **Releases**.
2. Double-click it. There is nothing to install.

The EXE is not signed, so Windows SmartScreen may warn you on first start. Choose “More info” → “Run anyway”, or build it yourself (see below).

The app opens in a Microsoft Edge window, or in your default browser if Edge is missing. The background process quits about five minutes after you close the window.

## Usage

1. Create a project on the left, for example for your own app.
2. Add the libraries you use, one per line:

   ```
   https://github.com/expressjs/express 4.17.1 npm:express
   https://github.com/psf/requests 2.31.0 PyPI:requests
   https://github.com/gin-gonic/gin
   ```

   Only the link is required. Without a version the app remembers the current one and reports later updates. With `npm:name` or `PyPI:name` (spelled exactly like that) it also asks [OSV](https://osv.dev) about issues in your version.
3. Click **Check this project** or **Check all projects**.

**Copy report for Claude** gives you a summary you can paste into an AI chat.

## GitHub token

Without a token GitHub allows only 60 requests per hour, and each entry needs several. With more than a few entries, [create a token](https://github.com/settings/tokens). Public repositories need no extra permissions.

## Your data

Everything is stored in `%AppData%\OpenSourceChecker\data.json`. The token is stored there **unencrypted**. It is only sent to the GitHub API. OSV only receives package names and versions.

## Limitations

- “No advisories found” does not mean a project is safe.
- Only the 50 most recent releases and up to 1000 tags are checked.
- If an advisory lists several patched version branches, only the first one is compared. Results are more precise with a package name (OSV).

## Build from source

Requires [Go](https://go.dev/dl/) 1.22 or newer. On Windows run `build.bat`.

For development, `OSC_DEBUG=1` prints the local address instead of opening a window. Tests: `go test ./...`

## License

[MIT](LICENSE)

https://discord.gg/z6CNA63S8Z
