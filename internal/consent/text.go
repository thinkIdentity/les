package consent

// Text holds every fixed string of the consent screens, so a translation is
// one more Text value (the localisation hook, 07 B9). Strings with verbs are
// fmt formats; their verbs and order must be kept. Category names and
// descriptions come from model.Domain.Info and are not part of this table.
// TestTextCoversAllOutput proves no wording is hard-coded elsewhere.
type Text struct {
	Header    string   // %s = version
	Intro     []string // lines under the header
	WillRead  string
	WillNever string
	Never     []string
	Report    string // %s = report folder
	Elevated  string // shown when --elevated is given
	OS        map[string]OSText

	YesGiven    string // %s = categories
	HostOnly    string // the category list with --only none
	WhatToScan  string
	Choose      string
	NoneChosen  string
	Declined    string
	ConfirmOne  string // %d, %s = count, categories
	ConfirmMany string
	YesWords    []string // answers that accept ("y", "yes")
	AllWords    []string // answers that choose every category
	NotOnList   string   // %d, %d = answer, list length
	NotOffered  string   // %q = answer
	NoneKnown   string

	// The second consent for admin-only checks (--elevated).
	AdminTitle   string
	AdminIntro   string
	AdminPromise string
	AdminAsk     string
	AdminYes     string
	AdminSkipped string
}

// OSText holds the OS-specific lines of the consent screen.
type OSText struct {
	Reads []string
	Note  string
}

// English is the default text.
var English = Text{
	Header: "LES %s · Local Exposure Scanner · offline · read-only\n\n",
	Intro: []string{
		"Checks this computer the way an infostealer would, without anything leaving it.",
		"Nothing is read until you choose what to scan and confirm.",
	},
	WillRead:  "Will read (only for the categories you choose):",
	WillNever: "Will never:",
	Never: []string{
		"use the network: no upload, download, update check or telemetry",
		"install or change anything: the scan is read-only",
		"show, save or log secret values: only type, location and count",
		"open browser cookie, password or history databases",
		"open cloud-only files (iCloud, OneDrive, Dropbox) or network drives",
	},
	Report:   "\nReport: %s  (only you can open it)\n",
	Elevated: "--elevated: admin-only checks are included. You are asked again before they run.\n",
	OS: map[string]OSText{
		"darwin": {
			Reads: []string{
				"~/.aws  ~/.ssh  ~/.config  ~/.npmrc  shell history",
				"~/Library/LaunchAgents  IDE and browser extension manifests",
				"macOS settings, through built-in read-only tools (fdesetup, spctl, ...)",
			},
			Note: "macOS may ask whether LES may read Desktop, Documents or Downloads.\nSaying no is fine: those folders are listed as \"not scanned\".",
		},
		"linux": {
			Reads: []string{
				"~/.aws  ~/.ssh  ~/.config  ~/.npmrc  shell history",
				"systemd user units  crontab  IDE and browser extension manifests",
				"system settings, from /etc, /proc and read-only tools (lsblk, systemctl, ...)",
			},
			Note: "Checks that need root show as \"Unknown\" unless you use --elevated. They never count as a pass.",
		},
		"windows": {
			Reads: []string{
				`%USERPROFILE%\.aws  .ssh  .npmrc  AppData\Roaming configs`,
				"PSReadLine history  Run keys  scheduled tasks  extension manifests",
				"Windows settings, from the registry and read-only tools (PowerShell Get-* cmdlets, ...)",
			},
			Note: "Windows may show a SmartScreen or antivirus prompt for unsigned test builds.\nLES reads credential locations the way an infostealer would, but sends nothing.",
		},
	},

	YesGiven:    "\nConsent given with --yes for: %s\n",
	HostOnly:    "host facts only",
	WhatToScan:  "\nWhat to scan (nothing is selected yet):\n",
	Choose:      "\nChoose categories: numbers or keys separated by commas, \"all\", or Enter for none\n> ",
	NoneChosen:  "\nNo categories chosen. Nothing was read.\n",
	Declined:    "Declined. Nothing was read.\n",
	ConfirmOne:  "\nScan %d selected category (%s)? [y/N] ",
	ConfirmMany: "\nScan %d selected categories (%s)? [y/N] ",
	YesWords:    []string{"y", "yes"},
	AllWords:    []string{"all", "a"},
	NotOnList:   "%d is not on the list (1-%d)",
	NotOffered:  "%q is not one of the offered categories",
	NoneKnown:   "no category recognised",

	AdminTitle:   "\nSecond consent: admin-only checks (--elevated)\n",
	AdminIntro:   "LES is running as administrator/root. These checks have no other way to read what they need:\n",
	AdminPromise: "They only read, like every other check, and nothing leaves this computer.\n",
	AdminAsk:     "Run these %d admin-only checks? [y/N] ",
	AdminYes:     "Admin-only checks accepted with --yes.\n",
	AdminSkipped: "Admin-only checks skipped: they show as Unknown and never count as a pass.\n",
}
