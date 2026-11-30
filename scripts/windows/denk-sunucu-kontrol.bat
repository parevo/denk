@echo off
rem Denk: lists the servers AoE2:DE contacts, for five minutes.
rem Reads the Windows DNS cache and the game's open connections. Installs
rem nothing, needs no administrator rights, sends nothing, and writes only
rem denk-sonuc.txt on the desktop.
title Denk sunucu kontrolu
echo.
echo   Denk sunucu kontrolu
echo   - Bir sey kurmaz, yonetici izni istemez, hicbir yere veri gondermez.
echo   - 5 dakika boyunca oyunun baglandigi sunucu adlarina bakar.
echo   - Sonucu masaustune denk-sonuc.txt olarak yazar.
echo.
if not defined DENK_SECONDS (
  echo   Baslamak icin bir tusa bas, vazgecmek icin pencereyi kapat.
  pause >nul
)
powershell.exe -NoLogo -NoProfile -Command "$ErrorActionPreference='SilentlyContinue'; $f='worldsedgelink|playfab|ageofempires|feral|xboxlive'; $r=@{}; $n=0; $s=300; if ($env:DENK_SECONDS) { $s=[int]$env:DENK_SECONDS }; $end=(Get-Date).AddSeconds($s); Write-Host ''; Write-Host '  BASLADI. Simdi oyunu ac ve sifreli bir lobi kur.' -ForegroundColor Green; Write-Host '  Bu pencereyi kapatma, kendisi bitecek.'; Write-Host ''; while ((Get-Date) -lt $end) { Get-DnsClientCache | Where-Object { $_.Entry -match $f } | ForEach-Object { $r['DNS  ' + $_.Entry + '  ' + $_.Data]=1 }; $g=@(Get-Process -Name 'AoE2DE*'); if ($g.Count -gt 0) { $n=1; foreach ($q in $g) { $v=$q.MainModule.FileVersionInfo.FileVersion; if ($v) { $r['SURUM ' + $q.ProcessName + ' ' + $v]=1 } }; Get-NetTCPConnection -State Established | Where-Object { $g.Id -contains $_.OwningProcess -and $_.RemotePort -eq 443 } | ForEach-Object { $r['OYUN ' + $_.RemoteAddress]=1 } }; Write-Host -NoNewline ([string][char]13 + '  Kalan: ' + [int][Math]::Max(0,($end-(Get-Date)).TotalSeconds) + ' sn   Bulunan: ' + $r.Count + '   '); Start-Sleep -Seconds 2 }; $o=@('Denk sunucu kontrolu 1',('OYUN SURECI GORULDU: ' + $(if ($n) {'evet'} else {'hayir'}))) + @($r.Keys | Sort-Object); $path=Join-Path ([Environment]::GetFolderPath('Desktop')) 'denk-sonuc.txt'; if ($env:DENK_OUT) { $path=$env:DENK_OUT }; $ErrorActionPreference='Stop'; $o | Set-Content -LiteralPath $path -Encoding UTF8; Write-Host ''; Write-Host ('  BITTI: ' + $path) -ForegroundColor Green; if (-not $env:DENK_SECONDS) { Start-Process notepad.exe -ArgumentList ([char]34 + $path + [char]34) }"
set "code=%errorlevel%"
if not "%code%"=="0" echo   HATA: bu pencerenin ekran goruntusunu gonder.
if not defined DENK_SECONDS pause
exit /b %code%
