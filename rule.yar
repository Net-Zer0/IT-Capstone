rule EncryptedLoader {
    meta:
        description = "Detects SteamHijacker and Encrypted DojinerClient loader"
        sha256      = "e2e5f2dff7f4b9c5b8535e82af54abc58d5eb762d56250d93c9501f23ba152e4"
    strings:
        $enc_loader   = "ENCRYPTED_LOADER_DATA" wide ascii
        $enc_steam    = "ENCRYPTED_STEAM_DATA" wide ascii
        $steam_proc   = "STEAM_PROCESSES" wide ascii
        $steam_backup = "\\steam.back" wide ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        3 of them
}

rule WebView2Loader {
    meta:
        description = "Detects WebView2-based Steam Phishing login in Steam Installation Path"
    strings:
        $dll           = "%s\WebView2Loader.dll" wide ascii
        $phishing_page = "https://1062781420.dojiner.at/"
    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        all of them
}

rule LedgerGetStealer {
    meta:
        description = "Detects injection-based Ledger stealer variants for Ledger Wallet"
        sha256      = "724e291a7b59527a51bcf0279e5dafd7a71ac03de4b40b00bcee8dc123682c3f"
    strings:
        $phrase   = "24-word Secret Recovery Phrase" wide ascii
        $cdp      = "webSocketDebuggerUrl" wide ascii
        $c2_1     = "http://46.151.182.154/c8e1a4f2" wide ascii
        $c2_2     = "http://150.241.85.94/c8e1a4f2" wide ascii
        $c2_3     = "http://93.152.221.216/c8e1a4f2" wide ascii
        $log      = "ledgerget.log" wide ascii
        $injectJS = "relaunch with --remote-debugging-port=" wide ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        (
            all of ($phrase, $cdp) or
            ($cdp and $injectJS and ($log or 1 of ($c2_*)))
        )
}

rule DojinerClient {
    meta:
        description = "Detects Dojiner modular loader variants"
        sha256      = "8c1337c1fc9429020963c5516142e8f71a05277c88a8d5acf322a1009ac8799c"
    strings:
        $domain        = "dojiner.at" wide ascii nocase
        $loader_update = "update_loader" wide ascii
        $load_module   = "load_module" wide ascii
        $module_dll    = "module.dll" wide ascii
        $register      = "\"type\":\"register\"" wide ascii
        $task          = "MicrosoftEdgeUpdateBase" wide ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        (
            ($domain and 2 of ($loader_update, $load_module, $module_dll, $register, $task)) or
            (all of ($loader_update, $load_module, $module_dll) and 1 of ($register, $task))
        )
}
