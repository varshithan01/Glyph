rule Suspicious_PowerShell_Downloader {
    meta:
        description = "PowerShell combines remote script retrieval with hidden or dynamic execution"
    strings:
        $download = "DownloadString" ascii nocase
        $invoke = "Invoke-Expression" ascii nocase
        $iex = "IEX" ascii nocase
        $hidden = "-WindowStyle Hidden" ascii nocase
    condition:
        $download and (1 of ($invoke, $iex, $hidden))
}

rule Credential_Dumping_Indicators {
    meta:
        description = "Recognizable credential-dumping command or module indicators"
    strings:
        $mimikatz = "sekurlsa::logonpasswords" ascii nocase
        $lsadump = "lsadump::" ascii nocase
        $procdump = "procdump" ascii nocase
        $lsass = "lsass.exe" ascii nocase
    condition:
        any of ($mimikatz, $lsadump) or (all of ($procdump, $lsass))
}

rule Suspicious_Encoded_PowerShell {
    meta:
        description = "PowerShell invoked with hidden window and encoded command flag"
    strings:
        $ps = "powershell" ascii nocase
        $enc1 = "-EncodedCommand" ascii nocase
        $enc2 = " -enc " ascii nocase
        $hidden = "-WindowStyle Hidden" ascii nocase
    condition:
        $ps and $hidden and (1 of ($enc1, $enc2))
}

rule Suspicious_Reverse_Shell {
    meta:
        description = "Common interactive reverse-shell command pattern"
    strings:
        $bash_tcp = "/dev/tcp/" ascii nocase
        $sh_i = "bash -i" ascii nocase
        $nc_exec = "nc -e /bin/" ascii nocase
        $python_pty = "pty.spawn(\"/bin/" ascii nocase
    condition:
        ($bash_tcp and $sh_i) or $nc_exec or $python_pty
}
