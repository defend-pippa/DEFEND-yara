rule CISA_251126_01: trojan hides_artifacts {
	meta:
		author        = "CISA Code & Media Analysis"
		incident      = "251126"
		date          = "2025-07-23"
		last_modified = "20250724_1615"
		actor         = "n/a"
		family        = "n/a"
		capabilities  = "hides-artifacts"
		malware_type  = "trojan"
		tool_type     = "unknown"
		description   = "Detects malicious jar filter samples"
		sha256_1      = "c1f60ca5a5f7b94ab7122718a44b46de16c69d22c2eb62ce2948cab14bc78d50"
	strings:
		$s0 = { 6F 72 67 2F 61 70 61 63 68 65 2F 68 74 74 70 2F 63 6C 69 65 6E 74 }
		$s1 = { 2F 77 6F 2F 52 65 66 6C 65 63 74 55 74 69 6C 2E 63 6C 61 73 73 }
		$s2 = { 83 2E 9D 42 02 A3 81 42 02 B3 C7 57 34 C4 A8 21 }
		$s3 = { 8C 8E C0 B6 14 0E 92 08 89 EE EB 1A 11 7D F4 4E }
		$s4 = { 5B 97 FF F6 12 C9 16 F5 17 C8 5B 5F 44 0E 07 30 }
		$s5 = { A9 21 59 ED 8E 7A 28 D6 29 FA E3 D0 4C 3D 0F CE }
		$s6 = { 5A BD F7 24 E8 66 5F 07 2F 7C 0C 0E A9 E3 8D C5 }
		$s7 = { 05 1B AE 97 B1 88 FF 01 16 EF 3F 44 9E 5F 43 AE }
	condition:
		all of them
}
