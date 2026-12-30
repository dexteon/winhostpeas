######################## JAVA RUNTIME DETECTION ########################
# Detects Java installations (Oracle, OpenJDK, Adoptium, Microsoft, Amazon Corretto, etc.)
# via registry, common install paths, and running processes. Parses version strings
# and classifies against the CVE-2024-21210 / CVE-2024-21286 affected/fixed matrix.

Start-Section 'JAVA RUNTIME DETECTION'

function Get-FirstNonEmpty {
  foreach ($a in $args) { if ($null -ne $a -and "$a" -ne '') { return $a } }
  return ''
}

function Get-JavaVersionFromExe {
  param([string]$Path)
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
  # PASSIVE: the binary is never executed. Version comes from the JAVA_VERSION line of
  # the 'release' file in the JRE/JDK home, then from the file's version resource.
  $verStr = $null; $src = 'unknown'; $implementor = 'unknown'; $company = 'unknown'
  try {
    $binDir = Split-Path -Parent $Path
    $homeDir = if ($binDir) { Split-Path -Parent $binDir } else { $null }
    $candidates = @()
    if ($homeDir) {
      $candidates += (Join-Path $homeDir 'release')
      # jre\bin\java.exe: the JDK root one level higher can also carry a release file
      if ((Split-Path -Leaf $homeDir) -eq 'jre') { $candidates += (Join-Path (Split-Path -Parent $homeDir) 'release') }
    }
    foreach ($rf in $candidates) {
      if (-not (Test-Path -LiteralPath $rf -PathType Leaf)) { continue }
      foreach ($line in @(Get-Content -LiteralPath $rf -TotalCount 200 -ErrorAction SilentlyContinue)) {
        $s = [string]$line
        if (-not $verStr -and $s -match '^\s*JAVA_VERSION\s*=\s*"?([^"\r\n]+)"?') { $verStr = $matches[1].Trim(); $src = 'release file' }
        elseif ($implementor -eq 'unknown' -and $s -match '^\s*IMPLEMENTOR\s*=\s*"?([^"\r\n]+)"?') { $implementor = $matches[1].Trim() }
      }
      if ($verStr) { break }
    }
  } catch { }
  try {
    $vi = (Get-Item -LiteralPath $Path -ErrorAction Stop).VersionInfo
    if ($vi.CompanyName) { $company = [string]$vi.CompanyName }
    if (-not $verStr) {
      foreach ($cand in @($vi.ProductVersion, $vi.FileVersion)) {
        if ($cand -and ([string]$cand).Trim() -match '^\d') { $verStr = ([string]$cand).Trim(); $src = 'file version resource'; break }
      }
    }
  } catch { }
  $p = if ($verStr) { Parse-JavaVersionString $verStr } else { $null }
  if ($p -and $p.Major -le 0) { $p = $null }
  if (-not $p) {
    # Metadata missing or unparseable: report unknown. Never fall back to running the binary.
    $p = [pscustomobject]@{ Major = -1; Minor = 0; Patch = 0; Update = 0; Extra = 0; Raw = 'unknown' }
  }
  $p | Add-Member -MemberType NoteProperty -Name ExePath -Value $Path -Force
  $p | Add-Member -MemberType NoteProperty -Name VersionSource -Value $src -Force
  $p | Add-Member -MemberType NoteProperty -Name Implementor -Value $implementor -Force
  $p | Add-Member -MemberType NoteProperty -Name Company -Value $company -Force
  return $p
}

function Get-JavaFromRegistry {
  # Standard Java registry locations (Oracle, OpenJDK vendors)
  $regPaths = @(
    'HKLM:\SOFTWARE\JavaSoft\Java Runtime Environment',
    'HKLM:\SOFTWARE\JavaSoft\Java Development Kit',
    'HKLM:\SOFTWARE\JavaSoft\JRE',
    'HKLM:\SOFTWARE\JavaSoft\JDK',
    'HKLM:\SOFTWARE\WOW6432Node\JavaSoft\Java Runtime Environment',
    'HKLM:\SOFTWARE\WOW6432Node\JavaSoft\Java Development Kit',
    'HKLM:\SOFTWARE\WOW6432Node\JavaSoft\JRE',
    'HKLM:\SOFTWARE\WOW6432Node\JavaSoft\JDK'
  )
  $results = @()
  foreach ($rp in $regPaths) {
    if (-not (Test-Path $rp)) { continue }
    try {
      $versions = Get-ChildItem $rp -ErrorAction SilentlyContinue
      foreach ($v in $versions) {
        $vpath = $v.PSPath
        $prop = Get-ItemProperty $vpath -ErrorAction SilentlyContinue
        $verStr = Get-FirstNonEmpty $prop.'JavaVersion' $prop.'CurrentVersion' $v.PSChildName
        $javaHomeDir = Get-FirstNonEmpty $prop.'JavaHome' $prop.'RuntimeLib' ''
        $results += [pscustomobject]@{
          Source   = 'Registry'
          RegPath  = $vpath
          Version  = $verStr
          JavaHome = $javaHomeDir
        }
      }
    } catch { }
  }
  return $results
}

function Get-JavaFromCommonPaths {
  # Common install roots per vendor
  $roots = @(
    "${env:ProgramFiles}\Java",
    "${env:ProgramFiles(x86)}\Java",
    "${env:ProgramFiles}\Eclipse Adoptium",
    "${env:ProgramFiles(x86)}\Eclipse Adoptium",
    "${env:ProgramFiles}\Microsoft\jdk",
    "${env:ProgramFiles(x86)}\Microsoft\jdk",
    "${env:ProgramFiles}\Amazon Corretto",
    "${env:ProgramFiles(x86)}\Amazon Corretto",
    "${env:ProgramFiles}\Azul Zulu",
    "${env:ProgramFiles(x86)}\Azul Zulu",
    "${env:ProgramFiles}\RedHat\java",
    "${env:ProgramFiles(x86)}\RedHat\java",
    "${env:ProgramFiles}\Semerle",
    "${env:ProgramFiles(x86)}\Semerle",
    "${env:ProgramFiles}\BellSoft\LibericaJDK",
    "${env:ProgramFiles(x86)}\BellSoft\LibericaJDK"
  )
  $results = @()
  foreach ($root in $roots) {
    if (-not (Test-Path $root)) { continue }
    try {
      $dirs = Get-ChildItem $root -Directory -ErrorAction SilentlyContinue
      foreach ($d in $dirs) {
        $bin = Join-Path $d.FullName 'bin\java.exe'
        $jreBin = Join-Path $d.FullName 'jre\bin\java.exe'
        foreach ($exe in $bin, $jreBin) {
          if (Test-Path -LiteralPath $exe -PathType Leaf) {
            $results += [pscustomobject]@{
              Source  = 'Filesystem'
              Path    = $d.FullName
              ExePath = $exe
            }
          }
        }
      }
    } catch { }
  }
  return $results
}

function Get-JavaFromProcesses {
  $results = @()
  try {
    $procs = Get-CimInstance Win32_Process -Filter "Name = 'java.exe' OR Name = 'javaw.exe'" -ErrorAction SilentlyContinue
    foreach ($p in $procs) {
      if ($p.ExecutablePath) {
        $results += [pscustomobject]@{
          Source   = 'Process'
          PID      = $p.ProcessId
          ExePath  = $p.ExecutablePath
          Command  = $p.CommandLine
        }
      }
    }
  } catch { }
  return $results
}

function Parse-JavaVersionString {
  param([string]$VersionStr)
  if (-not $VersionStr) { return $null }
  # Handles: 17.0.21, 17.0.21.0.3, 21.0.13+7, 1.8.0_511, 8u511, 25.0.5, etc.
  if ($VersionStr -match '^(?:1\.)?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[._-](\d+))?(?:[._-](\d+))?') {
    $major = [int]$matches[1]
    # Java 8 uses 1.8.x; normalize to major=8
    if ($major -eq 1 -and $matches[2]) { $major = [int]$matches[2] }
    $minor = if ($matches[2] -and $major -ne 1) { [int]$matches[2] } elseif ($major -eq 8) { [int]$matches[2] } else { 0 }
    $patch = if ($matches[3] -and $major -ne 1) { [int]$matches[3] } elseif ($major -eq 8) { [int]$matches[3] } else { 0 }
    $update = if ($matches[4]) { [int]$matches[4] } else { 0 }
    $extra  = if ($matches[5]) { [int]$matches[5] } else { 0 }
    return [pscustomobject]@{ Major=$major; Minor=$minor; Patch=$patch; Update=$update; Extra=$extra; Raw=$VersionStr }
  }
  return $null
}

function Test-JavaAffected {
  param(
    [int]$Major,
    [int]$Minor,
    [int]$Patch,
    [int]$Update,
    [int]$Extra
  )
  # CVE-2024-21210 / CVE-2024-21286 affected matrix (Oracle Critical Patch Update)
  # Returns: $true if affected, $false if fixed/not-affected, $null if unknown/unsure
  switch ($Major) {
    8 {
      # Standard Java 8 NOT affected. Only Oracle Enterprise Performance Pack 8u511b33-perf affected.
      # Without vendor info, we can't reliably detect the perf pack. Flag as Info.
      return $null
    }
    11 {
      # Standard Java 11 builds and ARM64 NOT affected
      return $false
    }
    17 {
      # 17.0.6 through 17.0.21 (including Oracle 17.0.21.0.3 and earlier) affected
      # Fixed in 17.0.21.1
      if ($Minor -eq 0 -and $Patch -ge 6 -and $Patch -le 21) {
        if ($Patch -eq 21 -and $Update -ge 1) { return $false }  # 17.0.21.1+ fixed
        if ($Patch -eq 21 -and $Update -eq 0 -and $Extra -le 3) { return $true } # 17.0.21.0.3 and earlier
        if ($Patch -lt 21) { return $true }
      }
      return $false
    }
    21 {
      # Up to 21.0.13 (including Oracle 21.0.13.0.3 and earlier) affected
      # Fixed in 21.0.13.1
      if ($Minor -eq 0 -and $Patch -le 13) {
        if ($Patch -eq 13 -and $Update -ge 1) { return $false } # 21.0.13.1+ fixed
        if ($Patch -eq 13 -and $Update -eq 0 -and $Extra -le 3) { return $true } # 21.0.13.0.3 and earlier
        if ($Patch -lt 13) { return $true }
      }
      return $false
    }
    25 {
      # Up to 25.0.5 (including Oracle 25.0.5.0.3 and earlier) affected
      # Fixed in 25.0.5.1
      if ($Minor -eq 0 -and $Patch -le 5) {
        if ($Patch -eq 5 -and $Update -ge 1) { return $false }
        if ($Patch -eq 5 -and $Update -eq 0 -and $Extra -le 3) { return $true }
        if ($Patch -lt 5) { return $true }
      }
      return $false
    }
    27 {
      # Up to 27.0.1 (including Oracle 27.0.1.0.3 and earlier) affected
      # Fixed in 27.0.1.1
      if ($Minor -eq 0 -and $Patch -le 1) {
        if ($Patch -eq 1 -and $Update -ge 1) { return $false }
        if ($Patch -eq 1 -and $Update -eq 0 -and $Extra -le 3) { return $true }
        if ($Patch -eq 0) { return $true }
      }
      return $false
    }
    { $_ -in @(18,19,20,22,23,24,26) } {
      # Non-LTS/interim branches do not receive fixes / not affected per advisory
      return $false
    }
    default { return $null }
  }
}

function Format-JavaVersion {
  param($v)
  if (-not $v -or $v.Major -lt 0) { return 'unknown' }
  $base = "{0}.{1}.{2}" -f $v.Major, $v.Minor, $v.Patch
  if ($v.Update -gt 0) { $base += ".{0}" -f $v.Update }
  if ($v.Extra -gt 0) { $base += ".{0}" -f $v.Extra }
  return $base
}

# ---- Collect all Java installations ----
$javaAll = @()

# From registry
$regHits = Get-JavaFromRegistry
foreach ($r in $regHits) {
  $parsed = Parse-JavaVersionString $r.Version
  if ($parsed) {
    $parsed | Add-Member -MemberType NoteProperty -Name Source -Value $r.Source -Force
    $parsed | Add-Member -MemberType NoteProperty -Name JavaHome -Value $r.JavaHome -Force
    $parsed | Add-Member -MemberType NoteProperty -Name RegPath -Value $r.RegPath -Force
    $javaAll += $parsed
  }
}

# From common filesystem paths
$fsHits = Get-JavaFromCommonPaths
foreach ($f in $fsHits) {
  $ver = Get-JavaVersionFromExe $f.ExePath
  if ($ver) {
    $ver | Add-Member -MemberType NoteProperty -Name Source -Value $f.Source -Force
    $ver | Add-Member -MemberType NoteProperty -Name InstallPath -Value $f.Path -Force
    $javaAll += $ver
  }
}

# From running processes
$procHits = Get-JavaFromProcesses
foreach ($p in $procHits) {
  $ver = Get-JavaVersionFromExe $p.ExePath
  if ($ver) {
    $ver | Add-Member -MemberType NoteProperty -Name Source -Value $p.Source -Force
    $ver | Add-Member -MemberType NoteProperty -Name PID -Value $p.PID -Force
    $ver | Add-Member -MemberType NoteProperty -Name CommandLine -Value $p.Command -Force
    $javaAll += $ver
  }
}

# Dedupe by install folder: the registry gives the home folder, the file system and the
# process list give home\bin\java.exe. Of two hits for one folder, the one whose version
# was read from the installation itself wins.
$seen = [ordered]@{}
foreach ($j in $javaAll) {
  $key = Get-FirstNonEmpty $j.ExePath $j.InstallPath $j.JavaHome ('{0}.{1}.{2}' -f $j.Major, $j.Minor, $j.Patch)
  $key = (([string]$key).Trim().Trim('"') -replace '(?i)\\bin\\javaw?\.exe$', '').TrimEnd('\').ToLower()
  if (-not $seen.Contains($key) -or ($j.ExePath -and -not $seen[$key].ExePath)) { $seen[$key] = $j }
}
$javaUnique = @($seen.Values)

if ($javaUnique.Count -eq 0) {
  Add-Finding -Severity Info -Category 'Java' -Title 'No Java runtime detected' `
    -Detail 'Checked registry (JavaSoft), common vendor install paths, and running java.exe/javaw.exe processes.' `
    -Remediation 'If Java is required, ensure it is installed and patched to a supported version.'
}
else {
  $affected = @()
  $fixed = @()
  $unknown = @()
  
  foreach ($j in $javaUnique) {
    $verStr = Format-JavaVersion $j
    $aff = Test-JavaAffected $j.Major $j.Minor $j.Patch $j.Update $j.Extra
    $src = $j.Source
    $loc = Get-FirstNonEmpty $j.ExePath $j.InstallPath $j.JavaHome 'unknown'
    $detail = "Version: $verStr | Source: $src | Location: $loc"
    if ($j.VersionSource) { $detail += " | Version from: $($j.VersionSource) | Implementor: $($j.Implementor) | Company: $($j.Company)" }
    if ($j.PID) { $detail += " | PID: $($j.PID)" }
    if ($j.CommandLine) { $detail += " | Cmd: $($j.CommandLine.Substring(0,[math]::Min(120,$j.CommandLine.Length)))" }
    
    if ($aff -eq $true) {
      $affected += [pscustomobject]@{ Version=$verStr; Detail=$detail; Raw=$j }
      Add-Finding -Severity Critical -Category 'Java' -Title "VULNERABLE Java $verStr detected (CVE-2024-21210/21286)" `
        -Detail $detail `
        -Remediation 'Upgrade to the fixed release per the Oracle CPU: Java 17 -> 17.0.21.1+, Java 21 -> 21.0.13.1+, Java 25 -> 25.0.5.1+, Java 27 -> 27.0.1.1+. Remove if not required.'
    }
    elseif ($aff -eq $false) {
      $fixed += [pscustomobject]@{ Version=$verStr; Detail=$detail; Raw=$j }
      Add-Finding -Severity Info -Category 'Java' -Title "Java $verStr (not affected or patched)" `
        -Detail $detail `
        -Remediation 'No action required for this version.'
    }
    else {
      $unknown += [pscustomobject]@{ Version=$verStr; Detail=$detail; Raw=$j }
      Add-Finding -Severity Low -Category 'Java' -Title "Java $verStr (affect status unknown - Java 8 or vendor-specific)" `
        -Detail ($detail + ' | Java 8 standard is not affected; Oracle Enterprise Performance Pack 8u511b33-perf IS affected. Verify vendor and build.') `
        -Remediation 'Identify the vendor (Oracle, Adoptium, Microsoft, Amazon, Azul, Red Hat, BellSoft) and check their security bulletin for this version.'
    }
  }
  
  # Summary finding
  $sumParts = @()
  if ($affected.Count -gt 0) { $sumParts += "{0} VULNERABLE" -f $affected.Count }
  if ($fixed.Count -gt 0) { $sumParts += "{0} patched/not-affected" -f $fixed.Count }
  if ($unknown.Count -gt 0) { $sumParts += "{0} uncertain (Java 8 / vendor-specific)" -f $unknown.Count }
  Add-Finding -Severity $(if ($affected.Count -gt 0) { 'Critical' } elseif ($unknown.Count -gt 0) { 'Low' } else { 'Info' }) -Category 'Java' `
    -Title "Java runtime summary: $($sumParts -join ', ')" `
    -Detail (($javaUnique | ForEach-Object { "  {0} | {1}" -f (Format-JavaVersion $_), (Get-FirstNonEmpty $_.ExePath $_.InstallPath $_.JavaHome 'n/a') }) -join "`n") `
    -Remediation 'Prioritize upgrading any VULNERABLE runtimes. For uncertain (Java 8), confirm vendor/build against Oracle CPU.'
}