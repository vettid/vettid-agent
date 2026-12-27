//go:build windows

package install

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// An upgrade for a domain member asks, before it changes anything,
// whether a domain controller answers for the member's domain: off the
// domain's network the token check after the files are swapped can only
// refuse, after the service was stopped and its runs ended. Only "no such
// domain, or none reachable" (1355) stops it there; any other answer goes
// on to the token check, which stays the judge: an answer proves
// nothing. (chosen; not in the spec)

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
func askBeforeUpgrade(m Member) error {
	sid, err := windows.StringToSid(m.SID)
	if err != nil {
		return nil // CheckMember read it; the token check decides
	}
	local, err := localAccountDomain()
	if err != nil || inDomain(sid, local) || !domainUser(sid) {
		return nil
	}
	if err := askDomainController(sid); err != nil {
		return fmt.Errorf("%w: %w", ErrTokenNotBuilt, err)
	}
	return nil
}

// askDomainController asks whether a domain controller answers for the
// domain of member, a domain account's SID; nil unless the answer is
// ERROR_NO_SUCH_DOMAIN. A test seam.
var askDomainController = realAskDomainController

func realAskDomainController(member *windows.SID) error {
	domain, err := accountDomainOf(member)
	if err != nil {
		return nil // no question to ask: the token check decides
	}
	name, flags := domainNameFor(member, domain)
	if name == "" {
		return nil
	}
	return askByName(name, flags)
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

// domainNameFor is the name to ask for domain by, and how it is given:
// its DNS name when Windows gives one (this computer's own domain from
// its policy, or a domain it trusts), otherwise the short name the
// member's account is looked up under.
func domainNameFor(member, domain *windows.SID) (string, uint32) {
	if n := primaryDNSName(domain); n != "" {
		return n, dsIsDNSName
	}
	if n := trustedDNSName(domain); n != "" {
		return n, dsIsDNSName
	}
	_, flat, _, err := member.LookupAccount("")
	if err != nil || flat == "" {
		return "", 0
	}
	return flat, dsIsFlatName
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
	for _, t := range unsafe.Slice(buf, count) {
		if t.DomainSID != nil && t.DomainSID.IsValid() && t.DomainSID.Equals(domain) && t.DNSDomainName != nil {
			return windows.UTF16PtrToString(t.DNSDomainName)
		}
	}
	return ""
}
