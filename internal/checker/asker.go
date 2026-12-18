package checker

// What the pass asks of its asker (AGENT-LINUX-CHECKER §3.2 step 3).

// Answer is what the asker says for the whole pass (§3.2 step 3): the same
// for every request, since all are for the same member.
type Answer struct {
	Result     string
	Reasons    []string
	NotChecked []string
	Polkit     string
}

// Asker asks logind and polkitd (§6); BusAsker is the production one.
type Asker interface{ Ask() Answer }

// NoBusAsker answers "not checked" with one fixed code, as part C1 did: no
// bus question is made. It stays for builds and tests with no bus.
type NoBusAsker struct{}

// Ask answers not checked.
func (NoBusAsker) Ask() Answer {
	return Answer{Result: ResultNotChecked, NotChecked: []string{CodeNoBus}}
}
