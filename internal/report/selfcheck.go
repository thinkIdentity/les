package report

// SelfQuestion is one self-attestation item (06 §4). Answers stay in the
// page; they are included in the JSON export only if the user ticks any.
type SelfQuestion struct {
	ID   string
	Text string
}

// SelfCheck lists the 19 items a scanner cannot see.
var SelfCheck = []SelfQuestion{
	{"SELF-01", "I use passkeys (or an authenticator app) for GitHub"},
	{"SELF-02", "I use passkeys or an authenticator for Google / Microsoft accounts"},
	{"SELF-03", "I use passkeys or an authenticator for my bank"},
	{"SELF-04", "My phone has a screen lock and an authenticator app"},
	{"SELF-05", "I have a SIM-swap / port-out lock with my mobile provider"},
	{"SELF-06", "I use a password manager for all passwords, not notes or spreadsheets"},
	{"SELF-07", "I don't reuse passwords across important sites"},
	{"SELF-08", "No credentials are in my photo gallery as screenshots"},
	{"SELF-09", "I don't send credentials to myself on chat apps or email"},
	{"SELF-10", "I keep separate work and personal GitHub accounts"},
	{"SELF-11", "My GitHub tokens are fine-grained and have expiry dates"},
	{"SELF-12", "I use separate browser profiles for work, personal and banking"},
	{"SELF-13", "I don't log into work systems on this laptop, or I use a separate profile and sign out"},
	{"SELF-14", "I run unknown repos and take-home tests in a VM or sandbox"},
	{"SELF-15", "I review every install command my AI agent proposes"},
	{"SELF-16", "I revoke keys after demos and hackathons"},
	{"SELF-17", "I have checked my email addresses on a breach-notification service (from another device, by my own choice)"},
	{"SELF-18", "I know how to report a suspected compromise to my employer"},
	{"SELF-19", "I have an offline or versioned backup"},
}
