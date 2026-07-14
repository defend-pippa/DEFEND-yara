rule CISA_261290_02: FIRESTARTER_shellcode backdoor captures_system_state_data cleans_traces_of_infection fingerprints_host persists_after_system_reboot {
	meta:
		author        = "CISA Code & Media Analysis"
		incident      = "261290"
		date          = "2026-4-3"
		last_modified = "20260406_732"
		actor         = "n/a"
		family        = "n/a"
		capabilities  = "captures-system-state-data cleans-traces-of-infection fingerprints-host persists-after-system-reboot"
		malware_type  = "backdoor"
		tool_type     = "unknownk"
		description   = "Detects CISCO Firepower FIRESTARTER_shellcode samples"
	strings:
		$1 = { 57 4C 8B 47 18 4D 85 C0 0F 84 C7 01 00 00 49 8B 38 48 85 FF }
		$2 = { 48 83 C6 08 4C 39 C6 0F 87 7A 01 00 00 4C 8B 0E }
		$3 = { 48 89 D7 4C 89 CE B9 D0 01 00 F3 A4 48 89 D7 57 48 C1 EF 0C 48 C1 E7 0C }
		$4 = { 0F 05 58 5F FF E0 90 90 }
	condition:
		3 of them
}
