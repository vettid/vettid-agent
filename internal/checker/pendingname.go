package checker

// PendingPrefix starts the name of a pairing's marker in the pass's state
// folder: pending-<n> says that n's result may not be what was checked
// (AGENT-LINUX-CHECKER §2); uninstall removes it with the pairing.
const PendingPrefix = "pending-"
