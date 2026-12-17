# Usage: pwsh -NoProfile -File tests\Test-Passive.ps1
# Guards the "passive, read only" promise: no part may execute a discovered Java binary,
# every part and the built script must parse, and the Java version reader must work from
# file metadata alone. Exits 1 on any failure. No Pester needed.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$fail = 0
function Check($name, $ok, $why) {
  if ($ok) { Write-Host "PASS  $name" -ForegroundColor Green }
  else { Write-Host "FAIL  $name  $why" -ForegroundColor Red; $script:fail++ }
}
function Get-Ast($file) {
  $t = $null; $e = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$t, [ref]$e)
  return [pscustomobject]@{ Ast = $ast; Errors = @($e) }
}

# 1. Parse every part and the built script.
$files = @(Get-ChildItem (Join-Path $root 'parts') -Filter '*.ps1') + @(Get-Item (Join-Path $root 'WinHostPEAS.ps1'))
foreach ($f in $files) {
  $r = Get-Ast $f.FullName
  Check "parse $($f.Name)" ($r.Errors.Count -eq 0) ($r.Errors | Select-Object -First 1 | ForEach-Object { $_.Message })
}

# 2. Textual guard: the old pattern (running a discovered path with -version).
$bad = @()
foreach ($f in $files) {
  $n = 0
  foreach ($line in (Get-Content -LiteralPath $f.FullName)) {
    $n++
    if ($line -match '^\s*#') { continue }
    if ($line -match '&\s*"?\$\{?\w*(Path|exe)\w*\}?"?\s+-version') { $bad += "$($f.Name):$n" }
  }
}
Check 'no "& $Path -version" style execution in any part or the built script' ($bad.Count -eq 0) ($bad -join ', ')

# 3. AST guard: the Java part must contain no call operator and no process launchers.
$java = Get-Ast (Join-Path $root 'parts\15_java.ps1')
$cmds = $java.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
$offenders = @()
foreach ($c in $cmds) {
  $name = $c.GetCommandName()
  if ($c.InvocationOperator -in 'Ampersand', 'Dot') { $offenders += "line $($c.Extent.StartLineNumber): call operator" }
  elseif ($name -match '^(Start-Process|Invoke-Expression|iex|Invoke-Command|icm|cmd|cmd\.exe|Start-Job)$') { $offenders += "line $($c.Extent.StartLineNumber): $name" }
}
$inv = $java.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Value -in 'Start', 'Invoke' }, $true)
foreach ($i in $inv) { $offenders += "line $($i.Extent.StartLineNumber): .$($i.Member.Value)()" }
Check '15_java.ps1 launches nothing' ($offenders.Count -eq 0) ($offenders -join '; ')

# 4. Behaviour: version from the release file, then unknown, with a decoy java.exe that must never run.
$fnNames = 'Get-FirstNonEmpty', 'Get-JavaVersionFromExe', 'Parse-JavaVersionString', 'Format-JavaVersion'
$fns = $java.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $fnNames }, $true)
Check 'java version functions found' ($fns.Count -eq $fnNames.Count) "found $($fns.Count)"
foreach ($fn in $fns) { . ([scriptblock]::Create($fn.Extent.Text)) }

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("whp_java_test_" + [guid]::NewGuid().ToString('N'))
try {
  New-Item -ItemType Directory -Path (Join-Path $tmp 'jdkA\bin') -Force | Out-Null
  New-Item -ItemType Directory -Path (Join-Path $tmp 'jdkB\bin') -Force | Out-Null
  # Decoys are text files, so running one would throw; a sentinel path guards against partial execution.
  Set-Content -LiteralPath (Join-Path $tmp 'jdkA\bin\java.exe') -Value 'not a real binary'
  Set-Content -LiteralPath (Join-Path $tmp 'jdkB\bin\java.exe') -Value 'not a real binary'
  Set-Content -LiteralPath (Join-Path $tmp 'jdkA\release') -Value @('IMPLEMENTOR="Test Vendor"', 'JAVA_VERSION="17.0.21.1"')
  $a = Get-JavaVersionFromExe (Join-Path $tmp 'jdkA\bin\java.exe')
  Check 'release file: version parsed' ($a -and $a.Major -eq 17 -and $a.Patch -eq 21 -and $a.Update -eq 1) ($a | Out-String)
  Check 'release file: source and implementor reported' ($a.VersionSource -eq 'release file' -and $a.Implementor -eq 'Test Vendor') ($a | Out-String)
  Check 'release file: ExePath kept' ($a.ExePath -like '*jdkA*java.exe') ''
  $b = Get-JavaVersionFromExe (Join-Path $tmp 'jdkB\bin\java.exe')
  Check 'no metadata: reports unknown, no execution' ($b -and $b.Major -eq -1 -and (Format-JavaVersion $b) -eq 'unknown') ($b | Out-String)
  $c = Get-JavaVersionFromExe (Join-Path $tmp 'missing\bin\java.exe')
  Check 'missing file: returns null' ($null -eq $c) ''
}
finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }

if ($fail) { Write-Host "$fail check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host 'All checks passed' -ForegroundColor Green
