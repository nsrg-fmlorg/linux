# What Windows says about the links on the volumes that came back from Linux.
#   pwsh rd.ps1 <dir with back-*.vhd> <outdir>
param([string]$In, [string]$Out)
$Out = (New-Item -ItemType Directory -Force $Out).FullName
foreach ($v in Get-ChildItem $In -Filter back-*.vhd) {
	"select vdisk file=""$($v.FullName)""`nattach vdisk`nselect partition 1`nassign letter=T" | Set-Content dp.txt
	diskpart /s dp.txt | Select-Object -Last 3
	& {
		"# $($v.Name), $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
		foreach ($d in ('T:\links', 'T:\lin' | Where-Object { Test-Path $_ })) {
			foreach ($l in Get-ChildItem -Force $d) {
				$t = "$($l.Target)"; if ($t.Length -gt 70) { $t = "$($t.Length) characters" }
				"$($l.FullName): $($l.Attributes), $($l.LinkType) -> $t"
				try {
					if ($l.PSIsContainer) { "  list: " + ((Get-ChildItem -Force $l.FullName -ErrorAction Stop | ForEach-Object Name) -join ' ') }
					else { $x = [IO.File]::ReadAllText($l.FullName); "  read: " + $x.Substring(0, [Math]::Min(40, $x.Length)).Replace("`r`n", ' / ') }
				} catch { "  error: $($_.Exception.Message)" }
				$q = cmd /c "dir /a ""$($l.FullName)"" 2>&1" | Select-String 'inside|File Not Found|denied|cannot|small|hosts|data' | Select-Object -First 2; "  cmd dir: $($q -join ' | ')"
			}
		}
		if (Test-Path 'T:\d\f') {
			$f = Get-Item 'T:\d\f'; "T:\d\f: $($f.Attributes), $($f.Length) bytes"
			try { "  sha256 " + (Get-FileHash -Algorithm SHA256 $f.FullName -ErrorAction Stop).Hash } catch { "  error: $($_.Exception.Message)" }
			"  compact: " + ((compact /q $f.FullName | Where-Object { $_ -match '\S' } | Select-Object -Last 3) -join ' | ')
		}
		"## chkdsk"; chkdsk T: | Where-Object { $_ -match '\S' } | Select-Object -Last 25; "chkdsk exit $LASTEXITCODE"
	} *>&1 | Tee-Object "$Out\windows-$($v.BaseName).txt"
	"select vdisk file=""$($v.FullName)""`ndetach vdisk" | Set-Content dp.txt
	diskpart /s dp.txt | Select-Object -Last 2
}
exit 0
