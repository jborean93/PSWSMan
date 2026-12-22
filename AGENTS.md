# AGENTS.md

Guidance for AI agents and other automation working in this repository.
Humans should read it too; it is the shortest accurate description of how the
project is built and tested.

## What this project is

PSWSMan is a cross platform PowerShell binary module that replaces the WSMan
(WinRM) client transport inside PowerShell 7.4+ with a pure C# implementation.
It hooks the internal `System.Management.Automation` (S.M.A) WSMan transport
classes at runtime using MonoMod detours, so the built-in remoting cmdlets
(`New-PSSession`, `Invoke-Command`, `Enter-PSSession`, ...) use this module's
client once `Enable-PSWSMan -Force` has been run.

The same client is also reachable without any hooks. `New-WinRMSession`
creates a PSSession through PowerShell's public custom remoting transport API
(`src/PSWSMan/CustomTransport/`), and `Invoke-WinRMCommand` and
`Enter-WinRMSession` run a command or an interactive session over the same
kind of session. The WinRS cmdlets (`Invoke-WinRSCommand`, `Send-WinRSFile`,
...) run `cmd.exe` commands without a PowerShell session. All of them take
their options as a `WinRMSessionOption`.

## Repository layout

| Path | Purpose |
| --- | --- |
| `build.ps1` | Entry point for every build and test action. Wraps InvokeBuild. |
| `manifest.psd1` | Pinned versions of the PowerShell build/test modules (InvokeBuild, Pester, Microsoft.PowerShell.PlatyPS, PSResourceGet, Obol for the test KDC) and the Python packages the authentication tests need. |
| `global.json` | Pins the .NET SDK (10.0.x) and selects `Microsoft.Testing.Platform` as the `dotnet test` runner. |
| `PSWSMan.slnx` | Solution file listing the three `src/` projects. |
| `src/PSWSMan/` | The PowerShell module assembly: cmdlets, S.M.A patches, authentication (GSSAPI, SSPI, CredSSP, Basic, certificate), TLS, PSRP session bridge (`WSManPSRPSession.cs`). Compiles against the S.M.A implementation assembly from the `System.Management.Automation` NuGet package. |
| `src/PSWSMan/Connection/` | The synchronous HTTP transport (`PSWSMan.Connection` namespace): one authenticated socket per `WSManHttpConnection`, a `WSManConnectionPool` handing them out under exclusive leases, and `WinRSShell`/`WinRSReceivePump` driving a WinRS shell with dedicated receive threads. Nothing in this folder may reference S.M.A types so it can be loaded by a plain unit test project. |
| `src/PSWSMan/CustomTransport/` | The hook-free PSSession behind `New-WinRMSession`: `WinRMConnectionInfo` and its transport manager plug into PowerShell's public custom transport API. The protocol work is done by `OutOfProcWSManTranslator` in `src/PSWSMan/Connection/`, which turns the OutOfProc packets PowerShell writes into WSMan shell operations through `IWSManShellOperations` and the Receive output back into packets, it has no S.M.A dependency so `PSWSMan.Connection.Tests` covers it with a fake shell. Only public or protected S.M.A members may be used here; the project compiles with `IgnoresAccessChecksTo` so the compiler will not catch a slip. The `TracePath` session option (`New-WinRMSessionOption -TracePath`) logs the translated traffic to a file. |
| `src/PSWSMan.Lib/` | Protocol-only library: WSMan/WinRS envelope building and response parsing. No PowerShell dependency, so it is unit testable with plain `dotnet test`. |
| `src/PSWSMan.Loader/` | Tiny `AssemblyLoadContext` used by `module/PSWSMan.psm1` to isolate the module's dependencies from the host process. It resolves them from `bin/<tfm>/PSWSMan.deps.json`, see "Dependencies and the load context". `tests/Alc.Tests.ps1` checks what lands in which context. |
| `src/Directory.Build.props` | Shared compiler settings (nullable enabled, unsafe allowed). |
| `src/Directory.Packages.props` | Central package management. All NuGet versions live here; `.csproj` files reference packages without a `Version`. |
| `module/` | The `.psd1` manifest and `.psm1` loader script copied verbatim into the built module. `ModuleVersion` here is the single source of truth for the version. |
| `docs/en-US/PSWSMan/` | Microsoft.PowerShell.PlatyPS markdown help (PlatyPS always nests pages under a folder named after the module). Cmdlet pages are compiled to MAML and `about_*.md` pages are copied as `about_*.help.txt` at build time. Edit the prose here when cmdlet parameters or behaviour change; run `tools/UpdateDocs.ps1` to sync the syntax and parameter metadata. |
| `tests/*.Tests.ps1` | Pester tests that run against the built module. Most connection tests need a real WinRM server and skip without one. |
| `tests/data/` | Files the tests share. `WinRSCommandLine.json` holds the `ConvertTo-WinRSCommandLine` cases that both the `PSWSMan.Lib` unit tests and `tests/ConvertTo-WinRSCommandLine.Tests.ps1` run, and `print_argv.cs` is the argv printer the Pester test compiles on the WinRM host, at the relative `file_path` of the cases under the shell's working directory, to run each expected line verbatim. `RecordingHost.cs` has `PSHost` implementations that record every member called on them, for tests of host calls and the host wrapper. |
| `tests/common.ps1` | Dot-sourced by every Pester file. Imports the built module and runs `Enable-PSWSMan -Force`. |
| `tests/units/<Project>/` | .NET unit test projects (TUnit). Each directory is discovered and run automatically by the `Test` task. |
| `tests/units/PSWSMan.Authentication.Tests/` | Drives the module's authentication contexts (GSSAPI, Windows SSPI, Devolutions) against an independent acceptor, the pyspnego library, over stdin/stdout. `acceptor.py` is the Python side. These tests skip when Python with pyspnego is not available. The Kerberos tests also need the Obol KDC that `build.ps1` starts around the unit test run (`Invoke-WithTestKdc` in `tools/common.ps1`) and skip without it, see "Testing". |
| `tools/` | Scripts used by `build.ps1`. `InvokeBuild.ps1` defines the tasks; `common.ps1` holds the `Manifest` class and helpers. `UpdateDocs.ps1` regenerates the markdown help from the built module. `SetupWinCI.ps1` configures the Windows CI runner as a WinRM target (listeners, local user, certificate auth, JEA) and writes the matching `test.settings.json`. Run it under Windows PowerShell as an administrator. |
| `output/` | Git-ignored. Built module, nupkg, downloaded PowerShell versions, cached build modules, and test results all land here. Never commit or hand-edit it. |
| `CHANGELOG.md` | Update under the top (unreleased) heading for any user-visible change. |

## Prerequisites

- .NET SDK 10.0.x (see `global.json`; `rollForward` is `latestFeature`).
- PowerShell 7.4 or newer to run the module. The build scripts themselves only need 7.2.
- Network access on first run. The build script downloads the pinned
  PowerShell modules into `output/Modules` via ModuleFast, and `dotnet`
  restores NuGet packages, including `System.Management.Automation`, into the
  usual NuGet cache. Both are cached afterwards.
- Global dotnet tools `dotnet-coverage` and `dotnet-reportgenerator-globaltool`
  are installed automatically by the `Test` task if missing.

## The one command to know

The official way to build and test this project is `build.ps1`. It installs
any missing dependencies, builds the module, runs the tests with coverage, and
produces the same artifacts CI does.

```powershell
pwsh -File ./build.ps1 -Configuration Debug|Release -Task Build|Test
```

`-Configuration` defaults to `Debug` and `-Task` defaults to `Build`. The
faster per-project commands further down are for quick iteration only. Before
calling a change done, run `-Task Build` followed by `-Task Test` and report
the result. When all the work is finished, also run the Pester tests once
without a `test.settings.json` (see "Running without a WinRM server" below),
CI has none so a test that needs a server has to skip rather than fail.

## Building

```powershell
pwsh -File ./build.ps1 -Task Build                          # Debug build
pwsh -File ./build.ps1 -Task Build -Configuration Release   # Release build
```

The `Build` task runs, in order: `Clean`, `BuildManaged` (`dotnet publish` of
`src/PSWSMan` for each target framework with `-p:Version` taken from
`module/PSWSMan.psd1`), `BuildModule` (copy `module/`), `BuildDocs` (PlatyPS
MAML) and `Package` (produces `output/PSWSMan.<version>.nupkg`). The module
is not signed.

The built module is at `output/PSWSMan/<version>/` and can be imported with
`Import-Module ./output/PSWSMan`.

Gotchas:

- `src/PSWSMan/PSWSMan.csproj` compiles against the implementation assembly
  under `runtimes/win/lib/<tfm>/` of the `System.Management.Automation` NuGet
  package rather than the reference assembly in `ref/`, because the module
  patches internal S.M.A types that the reference assembly omits. The package
  reference excludes every asset so none of its dependencies reach the
  published module. All projects build standalone with `dotnet build`.
- Binary modules cannot be unloaded. After rebuilding, always start a fresh
  `pwsh` process before importing the module again.
- Adding a NuGet dependency means adding a `PackageVersion` to
  `src/Directory.Packages.props` and an unversioned `PackageReference` in the
  `.csproj`. Do not put versions in `.csproj` files.
- Target frameworks are read from the `<TargetFrameworks>` element of
  `src/PSWSMan/PSWSMan.csproj` by the build script. Keep that element on the
  first `PropertyGroup`.

## Testing

`Test` does not build. Run `Build` first.

```powershell
pwsh -File ./build.ps1 -Task Build
pwsh -File ./build.ps1 -Task Test
```

The `Test` task runs, in order:

1. `TestSetup`: writes `output/TestResults/settings.json` restricting coverage
   to the module's own assemblies (those with a `.pdb`).
2. `PythonSetup`: creates a virtual environment at `output/python-venv` and
   installs the `PythonRequirements` pinned in `manifest.psd1`, with `uv`
   when it is on the PATH and otherwise with `python` and `pip`. Its
   interpreter is passed to the unit tests through `PSWSMAN_TEST_PYTHON`.
   Without either this warns and the tests needing it skip. The `kerberos`
   extra of pyspnego is python-gssapi, which the Kerberos acceptor needs on
   Linux and macOS; on Windows pyspnego uses SSPI and the extra adds nothing.
3. `UnitTests`: for every directory under `tests/units/`, runs `dotnet test
   --project <dir>` with coverage enabled, in the same `-Configuration` as the
   module so the line sets of both coverage reports match (a Debug build has
   sequence points on braces that Release does not). Output goes to
   `output/TestResults/Unit.<Project>.Coverage.cobertura.xml`. The whole run
   is wrapped in `Invoke-WithTestKdc` (`tools/common.ps1`), which starts an
   Obol KDC for the realm `PSWSMAN.TEST` with a user and a service account
   whose alias is the SPN `HTTP/winrm.pswsman.test`, and runs the tests in
   its krb5 environment (`KRB5_CONFIG`, `KRB5_KTNAME`, ...). On Windows the
   realm is also registered with Windows Kerberos machine wide
   (`Use-ObolSspiEnvironment -Scope MitRealm`, the `ksetup` registry keys),
   which needs an elevated session. The settings the tests read are passed as
   JSON in `PSWSMAN_TEST_KERBEROS`. Obol needs PowerShell 7.6, so with an
   older `pwsh`, or a non-elevated one on Windows, this warns and the
   Kerberos tests skip.
4. `PesterTests`: launches a separate `pwsh` process (downloaded into
   `output/PowerShell-<version>-<arch>/` if it does not match the current one)
   under `dotnet-coverage collect`, running all `tests/*.Tests.ps1`. Results
   go to `output/TestResults/Pester.xml` and
   `output/TestResults/Integration.Coverage.cobertura.xml`. The module
   assemblies (those with a `.pdb`, minus `PSWSMan.Loader`) are passed with
   `--include-files` so `collect` instruments them for the run. That `pwsh`'s
   S.M.A is copied next to them for the duration so the coverage settings'
   `DoesNotReturnAttribute = AllAssemblies` can see that
   `ThrowTerminatingError` does not return. The module keeps using
   PowerShell's S.M.A because the loader only resolves what
   `PSWSMan.deps.json` lists. `tests/units/Directory.Build.targets` copies
   S.M.A to the output of the unit test projects referencing `PSWSMan` for
   the same reason.
5. `CoverageReport`: merges the cobertura files with ReportGenerator, which
   combines the line and branch coverage of the unit and Pester runs per
   file, into `output/TestResults/Coverage.cobertura.xml`, writes an HTML
   report to `output/TestResults/CoverageReport/`, and prints a summary table
   of files with missing coverage.

Useful variations:

```powershell
# Test against a specific PowerShell version (downloads it if needed)
pwsh -File ./build.ps1 -Task Test -PowerShellVersion 7.4.0

# Test a nupkg produced elsewhere (this is what CI does)
pwsh -File ./build.ps1 -Task Test -ModuleNupkg output/*.nupkg
```

### Running a subset quickly

These shortcuts skip the dependency setup and coverage that `build.ps1`
provides. Use them while iterating, then run the full `-Task Test` before
finishing.

.NET unit tests do not need the module build at all:

```powershell
dotnet test --project tests/units/PSWSMan.Lib.Tests
# Filter to one test/class (Microsoft.Testing.Platform syntax)
dotnet test --project tests/units/PSWSMan.Lib.Tests -- --treenode-filter "/*/*/WSManClientTests/*"

# The authentication tests need pyspnego, point them at the venv the Test task made (absolute path)
PSWSMAN_TEST_PYTHON=$PWD/output/python-venv/bin/python dotnet test --project tests/units/PSWSMan.Authentication.Tests
```

The Kerberos tests in that project also need the KDC, run them through the
same wrapper the build uses. It needs PowerShell 7.6 for Obol, which the
`Test` task installs into `output/Modules`, and an elevated session on
Windows. On Linux and macOS set `KRB5CCNAME` first as for the Pester tests
below, the module's GSSAPI provider keeps its tickets in memory but the
variable keeps any stray `kinit` away from your own cache.

```powershell
pwsh -NoProfile -Command {
    Import-Module ./output/Modules/Obol
    . ./tools/common.ps1
    $env:PSWSMAN_TEST_PYTHON = (Resolve-Path ./output/python-venv/bin/python).Path
    Invoke-WithTestKdc { dotnet test --project tests/units/PSWSMan.Authentication.Tests }
}
```

Pester tests need a built module. Run them in a fresh process so a stale
assembly is never picked up. The Pester version pinned in `manifest.psd1` is
installed into `output/Modules` by the `Test` task; import it from there so
the pinned version is the one that runs.

```powershell
pwsh -NoProfile -Command {
    Import-Module ./output/Modules/Pester
    Invoke-Pester -Path ./tests/New-WinRMSessionOption.Tests.ps1 -Output Detailed
}
```

Coverage details for a single run:

```powershell
pwsh -File ./tools/CoverageReport.ps1 -Path ./output/TestResults/Coverage.cobertura.xml -Detailed
```

### Running without a WinRM server

CI has no `test.settings.json`, the Windows jobs configure the runner as a
WinRM target with `tools/SetupWinCI.ps1` and the others have no server at all.
`tests/common.ps1` reads the file from the repository root, so run a copy of
the tests from a directory without one. Do not move the real file aside, it
holds credentials. `output` and `module` are linked next to the copy as the
tests load the module relative to their own path.

```powershell
$dir = Join-Path ([IO.Path]::GetTempPath()) 'pswsman-nosettings'
Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Ignore
$null = New-Item -ItemType Directory -Path $dir
Copy-Item -Path ./tests -Destination (Join-Path $dir tests) -Recurse
foreach ($name in 'output', 'module') {
    $null = New-Item -ItemType SymbolicLink -Path (Join-Path $dir $name) -Target (Resolve-Path "./$name").Path
}
$pesterVersion = (Import-PowerShellDataFile ./manifest.psd1).PesterVersion
$env:PSModulePath = (Resolve-Path ./output/Modules).Path
pwsh -NoProfile -NonInteractive -File ./tools/PesterTest.ps1 -TestPath (Join-Path $dir tests) `
    -OutputFile (Join-Path $dir Pester.xml) -PesterVersion $pesterVersion
```

Every test must pass or skip. Check the `Tests Passed` summary and the
`Discovery ... failed` lines rather than the exit code, a test file that fails
discovery still exits with 0. Symbolic links on Windows need Developer Mode or
an elevated shell.

### Test conventions and gotchas

- Pester tests that need a real WinRM server are skipped, not failed, when no
  server is configured. A green local run therefore does not prove connection
  code works.
- `test.settings.json` in the repository root lists the servers those tests
  use, one entry per endpoint and credential with the auth methods and
  features that work there (schema in `tests/settings.schema.json`, field
  guide under "Testing against a WinRM server" in `README.md`). Tests select
  entries by capability through `Get-PSWSManTestServer` in `tests/common.ps1`
  and feed them to Pester's `-ForEach` (the entry is `$_` in the test), so a
  new connection test should filter on what it needs rather than assume a
  particular host. `Get-PSSessionSplat` turns an entry into the
  `New-PSSession` parameters and takes the `New-WinRMSessionOption`
  parameters as a hashtable, so it can disable certificate validation for
  entries marked `untrusted_certificate`. It is also what skips a test when
  no server matches, so call it before anything else that needs the server,
  including a child process that reads the settings file itself.
- Write test files through the file system path in `$TestDrive`, not a
  `TestDrive:` path. pwsh 7.6 on Windows creates a new file written with
  `Set-Content -LiteralPath TestDrive:\...` at the root of the current drive
  instead, without an error.
- `cmd.exe` cannot write arbitrary bytes. `Get-RawOutputCommand` in
  `tests/common.ps1` builds an `Invoke-WinRSCommand -Command` that writes
  exact bytes, given as hex or a `byte[]`, to stdout or stderr with a
  chosen exit code. It fits about 4KB in the 8191 characters `cmd.exe`
  allows.
- `test.settings.json` is git-ignored and contains credentials. Never commit
  it or copy its contents into other files. When present, its servers and
  credentials are meant to be used for manual testing too, such as proving
  out a POC or a one-off check outside the Pester tests. Read them from the
  file at run time (e.g. `Get-PSWSManTestServer | Get-PSSessionSplat` after
  dot-sourcing `tests/common.ps1`, or parsing the JSON in the script) rather
  than pasting them into commands or scripts. Dot-sourcing `common.ps1` also
  runs `Enable-PSWSMan -Force`, so parse the JSON directly when checking
  behaviour without the S.M.A patches.
- Every Pester file must start with `BeforeDiscovery { . ([IO.Path]::Combine($PSScriptRoot, 'common.ps1')) }`.
- Assertions use the Pester 6 `Should-*` commands (`Should-Be`, `Should-Throw -ExceptionMessage`, ...). The
  classic `Should -Be` form is disabled in the test run and fails.
- New .NET unit test projects go in `tests/units/<Name>/` using TUnit, with
  `<OutputType>Exe</OutputType>` and the shared `Directory.*.props` in
  `tests/units/`. Prefer referencing `PSWSMan.Lib`. `PSWSMan.Connection.Tests`
  references `PSWSMan` directly, which works only because the transport
  classes never touch S.M.A.
- Unit tests are for standalone logic (framing, parsing, pool bookkeeping).
  Do not add tests that stand up fake HTTP servers; connection behaviour is
  verified manually against a real WinRM host. The one process a unit test
  may spawn is the pyspnego acceptor in `PSWSMan.Authentication.Tests`, which
  checks the token exchange and message protection of each security library
  against an independent implementation without any HTTP involved. Tests
  needing it must go through `Acceptor.Start` so they skip cleanly, and tests
  needing the Kerberos realm through `KerberosRealm.Require`. The KDC is
  started by `build.ps1` around the run, never by a test, so the realm is the
  same for every test: one user, one service, pick the acceptor protocol and
  options per test instead. `Trace-Command -Name
  ClientTransport -FilePath ...` captures the transport and pump activity of the
  patched builtin cmdlets, `-SessionOption @{ TracePath = '...' }` that of
  `New-WinRMSession` and the WinRS cmdlets.
- The Kerberos tests on Linux and macOS run `kinit` and `kdestroy`. The
  `PesterTests` task points `KRB5CCNAME` at `output/TestResults/krb5cc` so
  they never touch your own tickets. When running Pester directly, set
  `$env:KRB5CCNAME = 'FILE:/tmp/pswsman-krb5cc'` (or any other path) first,
  otherwise they replace and then destroy your default credential cache.
- `build.ps1 -Task Test` instruments the built module for coverage. Do not
  run it while another `pwsh` process has `output/PSWSMan` imported, that
  process can crash with `BadImageFormatException`.

## Continuous integration

`.github/workflows/ci.yml` builds once on Ubuntu, uploads the nupkg, then runs
`build.ps1 -Task Test -ModuleNupkg` on a matrix of PowerShell 7.4, 7.5 and 7.6
on Windows, Linux, and macOS on both Apple silicon and Intel. Each test job
sets up Python for the authentication tests, and the Linux jobs install
gss-ntlmssp so MIT krb5 can do NTLM. Coverage goes to Codecov. Pushes to `main` and
version tags (`v*`) build in `Release` configuration; pull requests build
`Debug`. CI has no WinRM server, so only the non-connection Pester tests and
the .NET unit tests actually execute there.
The Kerberos unit tests do run in CI: the runner images have PowerShell 7.6
for Obol and the Windows runners are elevated. Put protocol logic in
`PSWSMan.Lib` so it can be covered by unit tests.

Actions in the workflows are pinned to a full commit hash with the version in a
trailing comment (`uses: actions/checkout@<sha> # v7.0.1`), do the same when
adding one. `.github/dependabot.yml` opens a weekly pull request updating them.

Releases are immutable, the tag and assets of a published release cannot
change, so a release is made in two steps:

1. Pushing a version tag matching `ModuleVersion` in `module/PSWSMan.psd1`,
   with the command in the comment above the `tags` trigger of `ci.yml`, runs
   that workflow. It builds and tests the nupkg, then creates a draft release
   for the tag with the nupkg attached. Re-running it replaces the asset of
   the draft.
2. Publishing the draft in the GitHub UI, after reviewing it and its notes,
   locks the tag and nupkg and runs `.github/workflows/publish.yml`. It
   downloads the nupkg from the release and pushes it to the PowerShell
   Gallery in the `publish` environment. The release must be published by a
   person, one published with the `GITHUB_TOKEN` does not trigger workflows.

A failure before the draft is published is fixed by deleting the draft and the
tag and pushing the tag again. Once published, the tag name cannot be reused
even if the release is deleted, and a version pushed to the PowerShell Gallery
cannot be replaced, a fix after that point is a new version.

## Code conventions

- The target framework's default C# version, `Nullable` enabled, file-scoped namespaces, 4-space indent. Public
  API in `PSWSMan.Lib` has XML doc comments. Private static fields use the
  `s_` prefix.
- Line endings are LF everywhere (`.gitattributes` sets `text=auto`). Trim
  trailing whitespace and end files with a newline.
- `.editorconfig` sets the code style and raises a chosen set of IDE rules
  (unused usings/members/assignments, readonly fields, formatting, naming) to
  warnings, which the build reports for the `src/` projects. They are errors in
  `Release` and CI builds (`TreatWarningsAsErrors`), so a clean local `Debug`
  build can still fail CI. Run `dotnet format <project> --severity warn` on
  each `src/` project to fix most of them. The test projects are not checked.
- Cmdlets live in `src/PSWSMan/Commands/`. Adding a cmdlet means also adding
  it to `CmdletsToExport` in `module/PSWSMan.psd1` and writing
  `docs/en-US/PSWSMan/<Verb-Noun>.md`. Parameter changes must be reflected
  in the markdown help. After building, `pwsh -File ./tools/UpdateDocs.ps1`
  (also the VS Code task "update docs") syncs the markdown with the built
  cmdlets: it refreshes syntax and parameter metadata, adds new parameters and
  input/output types, removes deleted ones, creates pages with placeholders
  for new cmdlets and refreshes the module page, while keeping the existing
  prose. Fill in any `{{ ... }}` placeholders it adds, including the one it
  writes for an empty RELATED LINKS section, so every page needs at least one
  link. Every cmdlet page needs a `HelpUri`, without one PlatyPS reads the
  online URI from the first related link of the built help and fails on a
  relative link. Pages for removed cmdlets must be deleted by hand.
- Add a line to `CHANGELOG.md` under the unreleased heading for anything a
  user would notice.
- Internal S.M.A members are only meant for the `Enable-PSWSMan` path
  (`src/PSWSMan/Patches/`, `WSManPSRPSession.cs` and the `Enable-PSWSMan`
  cmdlet). `IgnoresAccessChecksTo` is an assembly attribute and cannot be
  scoped to a namespace, so the compiler will not stop internal use anywhere
  else in `src/PSWSMan`. Outside that path prefer a public API; when there is
  none, mark the use with an `// Internal S.M.A API:` comment that says what
  it is, why no public API works and that it is a known risk. The current ones
  are `ErrorRecord.PreserveInvocationInfoOnce` (`Invoke-WinRSCommand`),
  the `ScriptBlock` constructor behind
  `New-RemoteCertificateValidationCallback`,
  `RemoteRunspace.ShouldCloseOnPop` (`Enter-WinRMSession`) and
  `PSEventManager.AddForwardedEvent` (event forwarding of `New-WinRMSession`
  and `Invoke-WinRMCommand`). `$using:` values are captured
  with the public AST and session state APIs in `UsingVariableParser`. `src/PSWSMan/CustomTransport/` must
  never use one. To audit, build a copy of the project against
  `ref/<tfm>/System.Management.Automation.dll` of the NuGet package without
  `IgnoresAccessChecksTo` and without the `Enable-PSWSMan` path files, every
  compile error is an internal use.

### Dependencies and the load context

`PSWSMan.dll` and its dependencies (`PSWSMan.Lib`, MonoMod, Devolutions.Sspi,
...) live in a private `AssemblyLoadContext` created by `PSWSMan.Loader`.
PowerShell can resolve types in `PSWSMan.dll` by name because the module
imports that assembly directly (`Import-Module -Assembly`). It cannot resolve
types from the dependencies (`[PSWSMan.Lib.WSManClient]` and `-as [type]`
fail), and those types can clash with copies of the same assembly in the
default context. So:

- Cmdlet parameter types must be either built-in types (BCL or
  `System.Management.Automation`) or types defined in `PSWSMan.dll` itself.
  Never use a dependency's type as a parameter type.
- Never write a dependency's object directly to the pipeline or expose one
  as a property type. Wrap it in a `PSWSMan` type that exposes the needed
  data through built-in or `PSWSMan` types. The wrapper may keep the
  dependency object internally.
- `PSWSMan.Loader` is shared by every runspace and stays loaded for the life
  of the process. Only one copy of the module can be loaded per process;
  `PSWSMan.psm1` refuses to import a copy from a different path.
- Dependencies are resolved from `bin/<tfm>/PSWSMan.deps.json` with
  `AssemblyDependencyResolver`, so keep the standard `dotnet publish` layout
  (RID specific assets in `bin/<tfm>/runtimes/`) intact. The native
  Devolutions library is loaded by name with `NativeLibrary.Load` against
  the module assembly in `ProviderLibs`, so the load context's
  `LoadUnmanagedDll` picks the `runtimes/<rid>/native` asset for the current
  RID from the deps.json. A project referencing `PSWSMan`, like the unit
  tests, gets the same from the host and its own deps.json.

The loader only loads assemblies listed in `PSWSMan.deps.json` into the
`PSWSMan` context. Anything not listed falls back to the default context,
which is the copy shipped with PowerShell or .NET. Whether a dependency is
bundled is therefore decided at build time by the `PackageReference`:

- To use PowerShell's copy, exclude the runtime assets like
  `System.Management.Automation` does. Only do this when every supported
  PowerShell version ships an assembly version at least as high as the one
  compiled against.
- To bundle a copy, use a plain `PackageReference`. Do not add
  `PrivateAssets="all"`: the SDK treats it as `Publish="false"` and the
  assembly is silently not published.
- An assembly that is part of the .NET shared framework, such as
  `System.Formats.Asn1`, is only published when the package version is
  higher than the runtime's. Otherwise build conflict resolution drops it and
  the runtime copy is used, whatever the `PackageReference` says.
- A bundled copy of an assembly PowerShell also loads has different types
  from PowerShell's copy, which is another reason for the rules above.

Check `PSWSMan.deps.json` and `bin/<tfm>/` in the built module to confirm
what was bundled.

### Verifying manually against a WinRM host

Connection behaviour is verified by hand, not by unit tests. The module must
be built, imported and enabled in a fresh process before any remoting cmdlet
goes through it. Without `Enable-PSWSMan -Force` the cmdlets use PowerShell's
own transport, and a stale process keeps the previously loaded assembly.

```powershell
pwsh -File ./build.ps1 -Task Build
pwsh -NoProfile -Command {
    Import-Module ./output/PSWSMan
    Enable-PSWSMan -Force
    $so = New-WinRMSessionOption -NoEncryption
    Invoke-Command -ComputerName host.example.test { hostname } -Credential $cred -SessionOption $so
}
```

Wrap scenarios that can stall (a remote command bouncing the network, a
black-holed host) in `timeout` and lower `-OperationTimeout` on the session
option, a lost `Receive` only surfaces once that timeout plus its grace
period elapses. Return plain properties rather than CIM instances from the
remote command, a pwsh install without `libmi` cannot deserialize them and
the failure looks like a transport error.

## Debugging

- `pwsh -NoExit -File ./tools/LaunchScript.ps1` imports the built module and
  enables it in an interactive session. `.vscode/launch.json` attaches the
  .NET debugger to that script.
- `Trace-Command -PSHost -Name ClientTransport -Expression { ... }` shows the
  transport-level hook activity of the patched builtin cmdlets from inside
  PowerShell.
- `New-WinRMSession` and the WinRS cmdlets do not write to that internal trace
  source. Pass `-SessionOption @{ TracePath = '...' }` to write their trace,
  including the OutOfProc packets of `New-WinRMSession`, to a file.
