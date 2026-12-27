//go:build windows

package install

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// An upgrade for a domain member asks, before it changes anything,
// whether a domain controller answers for the member's domain: off the
// domain's network the token check after the files are swapped can only
// refuse, after the service was stopped and its runs ended. It asks only
// by the domain's DNS name, which Windows gives for its own domain and
// the domains it trusts: by a short name alone, a network without
// NetBIOS can say no although the check would pass. Only "no such domain,
// or none reachable" (1355) stops it there; any other answer, or none
// within askTimeLimit, goes on to the token check, which stays the
// judge: an answer proves nothing. (chosen; not in the spec)

var (
	procDsGetDcNameW             = modnetapi32.NewProc("DsGetDcNameW")
	procDsEnumerateDomainTrustsW = modnetapi32.NewProc("DsEnumerateDomainTrustsW")
)

const (
	policyDNSDomainInformation = 12 // POLICY_INFORMATION_CLASS
	dsForceRediscovery         = 0x00000001
	dsIsFlatName               = 0x00010000
	dsIsDNSName                = 0x00020000
	dsDomainValidFlags         = 0x3F // in forest, outbound, tree root, primary, native, inbound
	errNoSuchDomainCode        = 1355 // ERROR_NO_SUCH_DOMAIN
)

// askBeforeUpgrade is the upgrade's question for m: for a domain member,
// ErrTokenNotBuilt with ERROR_NO_SUCH_DOMAIN when no domain controller
// answers for its domain (Refusal's text A); nil otherwise, and for a
// local member.
// say, if not nil, is told which domain is asked about, before the
// question.
func askBeforeUpgrade(m Member, say func(string)) error {
	sid, err := windows.StringToSid(m.SID)
	if err != nil {
		return nil // CheckMember read it; the token check decides
	}
	local, err := localAccountDomain()
	if err != nil || inDomain(sid, local) || !domainUser(sid) {
		return nil
	}
	if err := askDomainController(sid, say); err != nil {
		return fmt.Errorf("%w: %w", ErrTokenNotBuilt, err)
	}
	return nil
}

// askDomainController asks whether a domain controller answers for the
// domain of member, a domain account's SID, by the domain's DNS name; nil
// unless the answer, within askTimeLimit, is ERROR_NO_SUCH_DOMAIN, and
// nil without asking when Windows gives no DNS name. A test seam.
var askDomainController = realAskDomainController

// askTimeLimit bounds the question: it runs under the install lock, and
// Windows alone may take a minute. (chosen; not in the spec)
var askTimeLimit = 30 * time.Second

// domainDNSName is the DNS name of domain, member's domain, or ""; a test
// seam.
var domainDNSName = func(member, domain *windows.SID) string {
	if n := primaryDNSName(domain); n != "" {
		return n
	}
	return trustedDNSName(domain)
}

// askDCByName is askByName; a test seam.
var askDCByName = askByName

// askNow is time.Now; a test seam.
var askNow = time.Now

func realAskDomainController(member *windows.SID, say func(string)) error {
	domain, err := accountDomainOf(member)
	if err != nil {
		return nil // no question to ask: the token check decides
	}
	// One deadline over all of it: finding the DNS name may ask the
	// network too. A step not done by then, or an answer that comes
	// after it, goes on to the token check. What is left running past it
	// writes only to its own channel.
	deadline := askNow().Add(askTimeLimit)
	limit := time.NewTimer(askTimeLimit)
	defer limit.Stop()
	named := make(chan string, 1)
	go func() { named <- domainDNSName(member, domain) }()
	var name string
	select {
	case name = <-named:
	case <-limit.C:
		return nil
	}
	if name == "" || !askNow().Before(deadline) {
		return nil
	}
	if say != nil {
		say("Looking for a domain controller of " + name + "…")
	}
	answer := make(chan error, 1)
	go func() { answer <- askDCByName(name, dsIsDNSName) }()
	select {
	case err := <-answer:
		// Only "no such domain", in time, refuses; any other answer
		// goes on.
		if tokenCode(err) == errNoSuchDomainCode && askNow().Before(deadline) {
			return err
		}
		return nil
	case <-limit.C:
		return nil
	}
}

// askByName asks DsGetDcName, with forced rediscovery, for a domain
// controller of the domain name (given as flags says); nil unless the
// answer is ERROR_NO_SUCH_DOMAIN.
func askByName(name string, flags uint32) error {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil
	}
	var info uintptr
	r, _, _ := procDsGetDcNameW.Call(0, uintptr(unsafe.Pointer(n)), 0, 0, uintptr(flags|dsForceRediscovery), uintptr(unsafe.Pointer(&info)))
	if info != 0 {
		procNetAPIBufferFree.Call(info)
	}
	if uint32(r) == errNoSuchDomainCode {
		return fmt.Errorf("no domain controller answered for %s: %w", name, windowsError{code: errNoSuchDomainCode, err: windows.Errno(errNoSuchDomainCode)})
	}
	return nil
}

// accountDomainOf is the SID of the domain a domain account's SID is of:
// all but its last sub-authority.
func accountDomainOf(sid *windows.SID) (*windows.SID, error) {
	s := sid.String()
	i := strings.LastIndexByte(s, '-')
	if i < 0 || !domainUser(sid) {
		return nil, errors.New("not a domain account's SID")
	}
	return windows.StringToSid(s[:i])
}

// primaryDNSName is this computer's domain's DNS name, from its own
// policy (no network), if domain is that domain; otherwise "".
func primaryDNSName(domain *windows.SID) string {
	var attrs [12]uintptr // LSA_OBJECT_ATTRIBUTES, zeroed
	var policy uintptr
	if st, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs[0])), policyViewLocalInformation, uintptr(unsafe.Pointer(&policy))); uint32(st) != 0 {
		return ""
	}
	defer procLsaClose.Call(policy)
	var info *struct {
		Name, DNSDomainName, DNSForestName lsaUnicode
		DomainGUID                         windows.GUID
		SID                                *windows.SID
	}
	if st, _, _ := procLsaQueryInformationPolicy.Call(policy, policyDNSDomainInformation, uintptr(unsafe.Pointer(&info))); uint32(st) != 0 || info == nil {
		return ""
	}
	defer procLsaFreeMemory.Call(uintptr(unsafe.Pointer(info)))
	if info.SID == nil || !info.SID.IsValid() || !info.SID.Equals(domain) {
		return ""
	}
	return lsaText(info.DNSDomainName)
}

// lsaText is an LSA_UNICODE_STRING's text.
func lsaText(u lsaUnicode) string {
	if u.Buffer == nil || u.Length == 0 {
		return ""
	}
	return windows.UTF16ToString(unsafe.Slice(u.Buffer, u.Length/2))
}

// dsDomainTrusts is DS_DOMAIN_TRUSTSW.
type dsDomainTrusts struct {
	NetbiosDomainName *uint16
	DNSDomainName     *uint16
	Flags             uint32
	ParentIndex       uint32
	TrustType         uint32
	TrustAttributes   uint32
	DomainSID         *windows.SID
	DomainGUID        windows.GUID
}

// trustedDNSName is the DNS name of domain among the domains this
// computer's domain trusts and its forest, if Windows lists it with one;
// otherwise "".
func trustedDNSName(domain *windows.SID) string {
	var buf *dsDomainTrusts
	var count uint32
	r, _, _ := procDsEnumerateDomainTrustsW.Call(0, dsDomainValidFlags, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&count)))
	if buf != nil {
		defer procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	}
	if r != 0 || buf == nil {
		return ""
	}
	return trustDNSName(unsafe.Slice(buf, count), domain)
}

// trustDNSName is the DNS name of domain among trusts, if one of them is
// domain and has one; otherwise "".
func trustDNSName(trusts []dsDomainTrusts, domain *windows.SID) string {
	for _, t := range trusts {
		if t.DomainSID != nil && t.DomainSID.IsValid() && t.DomainSID.Equals(domain) && t.DNSDomainName != nil {
			if n := windows.UTF16PtrToString(t.DNSDomainName); n != "" {
				return n
			}
		}
	}
	return ""
}
