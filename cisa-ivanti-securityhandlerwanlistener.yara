rule CISA_251126_03: trojan installs_other_components exfiltrates_data {
	meta:
		author = "CISA Code & Media Analysis"

		incident = "251126"

		date = "2025-07-23"

		last_modified = "20250724_1615"

		actor = "n/a"

		family = "n/a"

		capabilities = "installs-other-components exfiltrates-data"

		malware_type = "trojan"

		tool_type = "unknown"

		description = "Detects malicious servlet filter class samples"

		sha256_1 = "b1b1cf33b8d3da35293d6b74c378f0cd9452a4351e26d07c896c4d9a8257ef89"
	strings:
		$s0 = { 53 65 72 76 6C 65 74 52 65 71 75 65 73 74 4C 69 73 74 65 6E 65 72 }

		$s1 = { 43 6C 61 73 73 4C 6F 61 64 65 72 }

		$s2 = { 53 65 72 76 6C 65 74 52 65 71 75 65 73 74 45 76 65 6E 74 }

		$s3 = { 2F 48 74 74 70 53 65 72 76 6C 65 74 52 65 73 70 6F 6E 73 65 }

		$s4 = { 48 74 74 70 53 65 73 73 69 6F 6E }

		$s5 = { 48 74 74 70 53 65 72 76 6C 65 74 52 65 73 70 6F 6E 73 65 }

		$s6 = { 68 65 61 64 65 72 56 61 6C 75 65 }

		$s7 = { 37 63 36 61 38 38 36 37 64 37 32 38 63 33 62 62 }

		$s8 = { 70 61 73 73 }

		$s9 = { 53 65 63 72 65 74 4B 65 79 53 70 65 63 }

		$s10 = { 15 68 74 74 70 73 3A 2F 2F 77 77 77 2E 6C 69 76 65 2E 63 6F 6D 2F }

		$s11 = { 52 65 66 65 72 65 72 }
	condition:
		all of them

}
