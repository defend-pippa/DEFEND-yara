rule CISA_251126_02: trojan {
	meta:
		author = "CISA Code & Media Analysis"

		incident = "251126"

		date = "2025-07-23"

		last_modified = "20250724_1615"

		actor = "n/a"

		family = "n/a"

		capabilities = "n/a"

		malware_type = "trojan"

		tool_type = "unknown"

		description = "Detects malicious servlet filter class loader samples"

		sha256_1 = "065c1c2fb17ba1c3f882bead409215df612673cd455698768ed71412f9190ba3"
	strings:
		$s0 = { 6F 72 67 2F 61 70 61 63 68 65 2F 68 74 74 70 }

		$s1 = { 63 6C 69 65 6E 74 2F 77 6F 2F 52 65 66 6C 65 63 74 55 74 69 6C }

		$s2 = { 53 65 63 75 72 69 74 79 48 61 6E 64 6C 65 72 57 61 6E 4C 69 73 74 65 6E 65 72 }

		$s3 = { 67 65 74 4C 69 73 74 65 6E 65 72 }

		$s4 = { 61 64 64 4C 69 73 74 65 6E 65 72 }

		$s5 = { 54 6F 6D 63 61 74 45 6D 62 65 64 64 65 64 43 6F 6E 74 65 78 74 }

		$s6 = { 67 7A 69 70 44 65 63 6F 6D 70 72 65 73 73 }

		$s7 = { 67 65 74 41 70 70 6C 69 63 61 74 69 6F 6E 45 76 65 6E 74 4C 69 73 74 65 6E 65 72 73 }

		$s8 = { 73 65 74 41 70 70 6C 69 63 61 74 69 6F 6E 45 76 65 6E 74 4C 69 73 74 65 6E 65 72 73 }

		$s9 = { 65 76 69 6C 43 6C 61 73 73 4E 61 6D 65 }
	condition:
		all of them

}
