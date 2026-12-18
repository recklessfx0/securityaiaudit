<#
.SYNOPSIS
  Install the security-audit pack into a project, or globally for the current user.

.EXAMPLE
  .\INSTALL.ps1 C:\src\my-app
  .\INSTALL.ps1 -Global
  .\INSTALL.ps1 C:\src\my-app -NoEvals

.DESCRIPTION
  Windows equivalent of INSTALL.sh. Copies security-audit/, the Claude skill and the slash command,
  appends the entry-point block to AGENTS.md/CLAUDE.md when needed, and keeps reports out of git.
  Re-running upgrades in place; refuses to overwrite a directory that is not a previous install.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Target,

    [switch]$Global,

    [switch]$NoEvals
)

$ErrorActionPreference = "Stop"
$Here = $PSScriptRoot
$Utf8 = New-Object System.Text.UTF8Encoding($false)

function Test-Installed([string]$Path, [string]$Marker) {
    return (Test-Path -LiteralPath (Join-Path $Path $Marker))
}

function Replace-Dir([string]$Source, [string]$Destination, [string]$Marker) {
    if (Test-Path -LiteralPath $Destination) {
        if (-not (Test-Installed $Destination $Marker)) {
            throw "refusing to overwrite $Destination`: it exists but is not a security-audit pack install"
        }
        Remove-Item -LiteralPath $Destination -Recurse -Force
    }
    Copy-Item -LiteralPath $Source -Destination $Destination -Recurse -Force
}

function Install-Pack([string]$PackDest, [string]$SkillsDir, [string]$CommandsDir) {
    Replace-Dir (Join-Path $Here "security-audit") $PackDest "00-methodology.md"
    if ($NoEvals -and (Test-Path -LiteralPath (Join-Path $PackDest "evals"))) {
        Remove-Item -LiteralPath (Join-Path $PackDest "evals") -Recurse -Force
    }
    Replace-Dir (Join-Path $Here ".claude\skills\security-audit") (Join-Path $SkillsDir "security-audit") "SKILL.md"
    Copy-Item -LiteralPath (Join-Path $Here ".claude\commands\security-audit.md") `
        -Destination (Join-Path $CommandsDir "security-audit.md") -Force
}

if ($Global) {
    $dest = Join-Path $HOME ".claude"
    $skills = Join-Path $dest "skills"
    $commands = Join-Path $dest "commands"
    New-Item -ItemType Directory -Force -Path $skills, $commands | Out-Null
    Install-Pack (Join-Path $dest "security-audit") $skills $commands
    Write-Host "Global install done: $dest (use /security-audit in any project)"
    exit 0
}

if (-not $Target) {
    Write-Host "usage: INSTALL.ps1 <project-dir> | -Global [-NoEvals]"
    exit 2
}
if (-not (Test-Path -LiteralPath $Target -PathType Container)) {
    Write-Host "no such directory: $Target"
    exit 1
}
$Target = (Resolve-Path -LiteralPath $Target).Path
# Windows paths are case-insensitive: compare ordinally ignoring case so c:\pack vs C:\Pack cannot slip past.
$cmp = [System.StringComparison]::OrdinalIgnoreCase
$targetNorm = [System.IO.Path]::GetFullPath($Target).TrimEnd('\', '/')
$hereNorm = [System.IO.Path]::GetFullPath($Here).TrimEnd('\', '/')
if ([string]::Equals($targetNorm, $hereNorm, $cmp)) {
    Write-Host "target is the pack itself; pick your project directory"
    exit 1
}
if ($targetNorm.StartsWith($hereNorm + '\', $cmp) -or $targetNorm.StartsWith($hereNorm + '/', $cmp)) {
    Write-Host "target is inside the pack; pick a project directory outside $Here"
    exit 1
}

$skills = Join-Path $Target ".claude\skills"
$commands = Join-Path $Target ".claude\commands"
New-Item -ItemType Directory -Force -Path $skills, $commands | Out-Null
Install-Pack (Join-Path $Target "security-audit") $skills $commands

foreach ($name in @("AGENTS.md", "CLAUDE.md")) {
    $dst = Join-Path $Target $name
    $block = [System.IO.File]::ReadAllText((Join-Path $Here $name))
    if (Test-Path -LiteralPath $dst) {
        $existing = [System.IO.File]::ReadAllText($dst)
        if ($existing -notmatch [regex]::Escape("security-audit/00-methodology.md")) {
            [System.IO.File]::AppendAllText($dst, "`n" + $block, $Utf8)
            Write-Host "appended audit block to existing $name"
        }
    }
    else {
        [System.IO.File]::WriteAllText($dst, $block, $Utf8)
    }
}

$gitignore = Join-Path $Target ".gitignore"
if ((Test-Path -LiteralPath (Join-Path $Target ".git")) -or (Test-Path -LiteralPath $gitignore)) {
    $entry = "security-audit-report/"
    $text = if (Test-Path -LiteralPath $gitignore) { [System.IO.File]::ReadAllText($gitignore) } else { "" }
    $lines = ($text -split "`r?`n") | ForEach-Object { $_.Trim() }
    if ($lines -notcontains $entry) {
        if ($text.Length -gt 0 -and -not $text.EndsWith("`n")) { $text += "`n" }
        $text += $entry + "`n"
        [System.IO.File]::WriteAllText($gitignore, $text, $Utf8)
    }
}

Write-Host "Installed into $Target. Start your agent there and run: /security-audit standard"
Write-Host "Toolkit: python security-audit/tooling/audit.py modules ."
