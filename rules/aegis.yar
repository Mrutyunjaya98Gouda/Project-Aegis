/*
 * The rules that Aegis ships with.
 *
 * They run on the raw disk, in overlapping pieces of 4 MiB, and not on files. A rule must
 * therefore not use `filesize` or an offset such as `at 0`, and its patterns must be found
 * close together: unrelated files share a piece.
 *
 * Each rule needs an example in aegis-analysis/tests/rules.rs. Add your own rules in
 * /etc/aegis/rules.d. A few rules cannot replace an antivirus program.
 */

rule Aegis_Test_Marker
{
    meta:
        description = "The harmless marker for testing Aegis"
    strings:
        $marker = "AEGIS-HARMLESS-TEST-MARKER-5f1c0d2e" ascii
    condition:
        $marker
}

rule EICAR_Test_File
{
    meta:
        description = "The harmless standard test file for antivirus programs"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        // Not written as text, so that antivirus programs leave this file alone.
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 }
    condition:
        $eicar
}

rule Autorun_Starts_Program
{
    meta:
        description = "An autorun.inf that starts a program"
    strings:
        $autorun = /\[autorun\][^\x00\[]{0,512}(open|shellexecute|shell\\[a-z]{1,32}\\command)[ \t]*=/ nocase
    condition:
        $autorun
}

rule Keystroke_Injection_Script
{
    meta:
        description = "A script for a device that types by itself, such as a Rubber Ducky"
        reference = "MITRE ATT&CK T1200"
    strings:
        $ducky = /(DELAY|DEFAULT_DELAY|DEFAULTDELAY) [0-9]{1,6}\r?\n((DELAY [0-9]{1,6}|GUI|WINDOWS|COMMAND|CTRL|ALT|ENTER|SHIFT)[^\n\x00]{0,32}\r?\n){1,16}STRING(LN)? /
    condition:
        $ducky
}

rule Shortcut_Runs_Shell
{
    meta:
        description = "A Windows shortcut that runs a command, as worms on USB disks do"
        reference = "MITRE ATT&CK T1091"
    strings:
        $shortcut = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $command = /(cmd(\.exe)?[ "].{0,128}\/[a-z]{0,3}[ckr]|powershell(\.exe)?[ "].{0,128}-(e|w|nop|c|ex)|msiexec(\.exe)?[ "].{0,128}http|mshta(\.exe)?[ "]|rundll32(\.exe)?[ "])/ nocase ascii wide
    condition:
        for any i in (1..#shortcut) : ($command in (@shortcut[i]..@shortcut[i] + 4096))
}

rule PowerShell_Hidden_Download
{
    meta:
        description = "A PowerShell command that hides itself and runs downloaded code"
        reference = "MITRE ATT&CK T1059.001"
    strings:
        $encoded = /powershell(\.exe)?[^\r\n\x00]{0,200} -e(nc|ncodedcommand)? +[A-Za-z0-9+\/]{64}/ nocase
        $download = /powershell(\.exe)?[^\r\n\x00]{0,200} -(w|windowstyle) +hidden[^\r\n\x00]{0,400}(downloadstring|downloadfile|invoke-webrequest|iwr )/ nocase
    condition:
        any of them
}

rule Ransom_Note
{
    meta:
        description = "The text of a ransom note"
        reference = "MITRE ATT&CK T1486"
    strings:
        $claim = /(your|all|important) [a-z ,]{0,40}files (have been|are|were) (encrypted|locked)/ nocase ascii wide
        $pay = /(bitcoin|monero|btc|ransom|decryptor|decryption key|\.onion)/ nocase ascii wide
    condition:
        for any i in (1..#claim) : ($pay in (@claim[i]..@claim[i] + 2048))
}
