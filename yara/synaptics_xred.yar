/*
  YARA rule — Synaptics loader / Delphi RAT family (xred / "Synaptics Pointing Device Driver")
  Source of truth: static string forensics on
    C:\ProgramData\Synaptics\Synaptics.exe
    SHA256 CDA14C0E58254CCFA0D2DC322F1CFC221E81AF31BA0B0E25ADF3E365EBE40015
  Markers below were verified byte-exact against both the standalone loader
  and infected carriers (e.g. adb.exe).

  Usage:
    yara -r -w synaptics.yar C:\
    yara -r -w synaptics.yar D:\ E:\ F:\
*/

rule Synaptics_Delphi_RAT_Loader
{
    meta:
        description     = "Synaptics-branded Delphi remote-control loader / binder (xred family)"
        family          = "Synaptics / xred Delphi RAT"
        sha256_sample   = "cda14c0e58254ccfa0d2dc322f1cfc221e81af31ba0b0e25adf3e365ebe40015"
        first_seen_hint = "2016-2017 (Drive ID era, site50.net free host)"
        author          = "static triage"

    strings:
        // --- C2 / update chain (highest fidelity) ---
        $u1 = "xred.site50.net" ascii wide
        $u2 = "SUpdate.ini" ascii wide
        $u3 = "Synaptics.rar" ascii wide
        $u4 = "SSLLibrary.dll" ascii wide
        $u5 = "freedns.afraid.org/api" ascii wide

        // --- exfil (SMTP) ---
        $m1 = "xredline1@gmail.com" ascii wide
        $m2 = "smtp.gmail.com" ascii wide

        // --- config / mode keys ---
        $k1 = "InjUpdate" ascii
        $k2 = "AUTOUPDATETIME" ascii
        $k3 = "AUTORUNINJ" ascii
        $k4 = "EXELINJ" ascii
        $k5 = "EXEINJ" ascii
        $k6 = "FIRSTINJ" ascii
        $k7 = "EXEURL1" ascii

        // --- masquerade / spread ---
        $b1 = "Synaptics Pointing Device Driver" ascii wide
        $b2 = "[autorun]" ascii
        $b3 = "autorun.inf" ascii wide

        // --- Turkish operator UI strings ---
        $t1 = "ControlCenter -> Aktif" ascii wide
        $t2 = "Auto Mail Sender" ascii wide
        $t3 = "G" ascii

    condition:
        // Require real chain evidence, not just one reused library string.
        (2 of ($u*)) or
        ($u1 and 1 of ($k*)) or
        (4 of ($k*) and 1 of ($b*)) or
        ($m1 and ($u2 or $u4)) or
        (filesize < 8MB and 5 of ($k*) and $b1)
}
