/*
   Amatera (ACR Stealer) 4.7.2-alpha1 ClickFix chain, seen December 24, 2026.
   Written from static analysis of one chain. The packed data and keys
   probably change between builds, so these rules target the loader code
   and the structure around it.
*/

rule ClickFix_Amatera_Stage2_CharArray_PowerShell
{
    meta:
        description = "Large PowerShell script that builds its text from thousands of [char][int] pieces"
        date = "2026-12-25"
        sha256 = "4cbf71f28e30754561a82066dba5dc0b00f65cdcad258738769e523ea2c3577e"
        confidence = "medium"
    strings:
        $char = "[char][int]$" ascii nocase
    condition:
        filesize > 1MB and filesize < 20MB and #char > 1000
}

rule ClickFix_Amatera_Stage3_Injector_PowerShell
{
    meta:
        description = "PowerShell injector that finds Windows functions by FNV-1a hash"
        date = "2026-12-25"
        sha256 = "7f2e9f373c177696c07c67e6c10489d83bad6b7653c19a947f7cbf55e04566f6"
        confidence = "high"
    strings:
        $h1 = "1249643017" ascii wide fullword
        $h2 = "2931164316" ascii wide fullword
        $h3 = "3221786346" ascii wide fullword
        $h4 = "2299245819" ascii wide fullword
        $h5 = "3139559470" ascii wide fullword
        $n1 = "RuntimeHost" ascii wide
        $n2 = "NativeCall" ascii wide
    condition:
        filesize < 5MB and (3 of ($h*) or (all of ($n*) and any of ($h*)))
}

rule ClickFix_Amatera_Stage4_Loader
{
    meta:
        description = "32-bit in-memory loader: hash loop and hashed function compares"
        date = "2026-12-25"
        sha256 = "17afb30759f29af5a771ebdbfdb5e4fce6482a29fcd5d54e3adbcb6551745e1d"
        confidence = "high"
    strings:
        $loop = { BA 62 6A 6C 6C 83 ED 01 72 10 0F B6 37 6B D2 1F }
        $c1 = { 81 FA 6C 1A A7 91 }
        $c2 = { 81 FA 46 5C 31 E8 }
        $c3 = { 81 FA 4E D9 0C 35 }
        $c4 = { 81 FA AA E1 F0 13 }
    condition:
        $loop or 3 of ($c*)
}

rule Amatera_Stealer_Encoded_Strings
{
    meta:
        description = "Amatera stealer with its encoded browser payload still inside"
        date = "2026-12-25"
        sha256 = "6f529c9bc0a835cb183e428c22d40fc8549d98d9a0de8316490b8b03016a1639"
        confidence = "high"
    strings:
        $key  = "app_bound_encrypted_key" xor(0x6d)
        $w1   = "mnemonic" xor(0x5a)
        $w2   = "derivation" xor(0x5a)
        $w3   = "passwordValue" xor(0x5a)
        $w4   = "chrome-extension://" xor(0x5a)
        $stub = { C7 07 F3 0F 1E FA C6 47 04 48 C6 47 05 B9 }
    condition:
        ($key and 2 of ($w*)) or ($stub and ($key or 2 of ($w*)))
}

rule Amatera_Stealer_Fake_Realtek_File
{
    meta:
        description = "Program posing as the Realtek audio service with no import table"
        date = "2026-12-25"
        sha256 = "6f529c9bc0a835cb183e428c22d40fc8549d98d9a0de8316490b8b03016a1639"
        confidence = "medium"
    strings:
        $name = "RtkAudioService.exe" wide
        $man  = "Realtek.Audio.RtkAudioService" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 3MB and all of them and
        uint32(uint32(0x3C)) == 0x00004550 and
        uint16(uint32(0x3C) + 24) == 0x010B and
        uint32(uint32(0x3C) + 24 + 104) == 0
}
