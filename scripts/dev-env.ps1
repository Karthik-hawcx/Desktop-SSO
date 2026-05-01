# Loads MSVC + Windows SDK environment from vcvarsall.bat into the current
# PowerShell session. Required because the project's MSVC Rust toolchain needs
# LIB/INCLUDE/PATH set up before `cargo build` can find kernel32.lib etc.
#
# Usage:  . .\scripts\dev-env.ps1

$vcvars = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat"
if (-not (Test-Path $vcvars)) {
    Write-Error "vcvarsall.bat not found at $vcvars. Install VS 2022 Build Tools with the C++ workload."
    return
}

& cmd.exe /c "`"$vcvars`" x64 1>nul && set" 2>$null | ForEach-Object {
    $idx = $_.IndexOf('=')
    if ($idx -gt 0) {
        $k = $_.Substring(0, $idx)
        $v = $_.Substring($idx + 1)
        Set-Item -Path "env:$k" -Value $v
    }
}

Write-Host "MSVC environment loaded. link.exe -> $((Get-Command link.exe -ErrorAction SilentlyContinue).Source)"
