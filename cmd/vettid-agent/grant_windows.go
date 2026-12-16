//go:build windows

package main

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
)

// The Windows Event Log's query API (wevtapi.dll), which x/sys does not
// wrap.
var (
	wevtapi       = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery  = wevtapi.NewProc("EvtQuery")
	procEvtNext   = wevtapi.NewProc("EvtNext")
	procEvtRender = wevtapi.NewProc("EvtRender")
	procEvtClose  = wevtapi.NewProc("EvtClose")
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryReverseDirection = 0x200
	evtRenderEventXML        = 1

	// The service control manager's event for a service that failed to
	// start: its inserts are the service's display name and the error
	// (as %%<number>), its binary data the service's own name in UTF-16
	// (measured).
	eventStartFailed = 7000

	errPrivilegeNotHeld = 1314 // ERROR_PRIVILEGE_NOT_HELD
)

// scmEvent is an event read from a log: its id, its time, its inserts
// in order and its binary data.
type scmEvent struct {
	ID     int
	Time   time.Time
	Params []string
	Binary string
}

// renderedEvent is the part of an event's XML that is read.
type renderedEvent struct {
	System struct {
		EventID     int `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
		Binary string `xml:"Binary"`
	} `xml:"EventData"`
}

// parseEventXML reads an event rendered as XML.
func parseEventXML(s string) (scmEvent, error) {
	var r renderedEvent
	if err := xml.Unmarshal([]byte(s), &r); err != nil {
		return scmEvent{}, err
	}
	e := scmEvent{ID: r.System.EventID}
	if t, err := time.Parse(time.RFC3339Nano, r.System.TimeCreated.SystemTime); err == nil {
		e.Time = t
	}
	for _, d := range r.EventData.Data {
		e.Params = append(e.Params, d.Value)
	}
	e.Binary = r.EventData.Binary
	return e, nil
}

// serviceDisplayName is the name install gives pairing n's service, as
// the service control manager's events name it.
func serviceDisplayName(n string) string { return "VettID agent connector (" + n + ")" }

// lastStartFailure is the service control manager's newest start
// failure for pairing n's service, read from the System log (which any
// interactive user may read); found is false when there is none.
var lastStartFailure = func(n string) (e scmEvent, found bool, err error) {
	display := serviceDisplayName(n)
	if strings.ContainsAny(display, `'"<>&`) {
		return scmEvent{}, false, fmt.Errorf("the service's name %q can't be looked up", display)
	}
	q := fmt.Sprintf("*[System[Provider[@Name='Service Control Manager'] and EventID=%d]] and *[EventData[Data[@Name='param1']='%s']]", eventStartFailed, display)
	x, err := newestEventXML("System", q)
	if err != nil || x == "" {
		return scmEvent{}, false, err
	}
	e, err = parseEventXML(x)
	return e, err == nil, err
}

// lastOwnEvent is the time of the newest entry pairing n's service wrote
// itself, in the Application log under its own source; zero when there
// is none. The service writes one each time it starts, once its token
// is checked; a start refused for want of a privilege never runs it.
var lastOwnEvent = func(n string) (time.Time, error) {
	x, err := newestEventXML("Application", fmt.Sprintf("*[System[Provider[@Name='%s']]]", channel.ServiceName(n)))
	if err != nil || x == "" {
		return time.Time{}, err
	}
	e, err := parseEventXML(x)
	return e.Time, err
}

// sameService says whether a start failure's binary data, when it has
// any, is pairing n's service's own name in UTF-16LE.
func sameService(e scmEvent, n string) bool {
	if e.Binary == "" {
		return true
	}
	want := strings.Builder{}
	for _, r := range windows.StringToUTF16(channel.ServiceName(n)) {
		fmt.Fprintf(&want, "%02X%02X", byte(r), byte(r>>8))
	}
	return strings.EqualFold(e.Binary, want.String())
}

// newestEventXML runs query against channel, newest first, and renders
// the first event found as XML; "" when none is found.
func newestEventXML(channelPath, query string) (string, error) {
	if err := wevtapi.Load(); err != nil {
		return "", err
	}
	cp, err := windows.UTF16PtrFromString(channelPath)
	if err != nil {
		return "", err
	}
	qp, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return "", err
	}
	rs, _, err := procEvtQuery.Call(0, uintptr(unsafe.Pointer(cp)), uintptr(unsafe.Pointer(qp)), evtQueryChannelPath|evtQueryReverseDirection)
	if rs == 0 {
		return "", fmt.Errorf("the System log could not be queried: %w", err)
	}
	defer procEvtClose.Call(rs)
	var ev uintptr
	var got uint32
	if r, _, err := procEvtNext.Call(rs, 1, uintptr(unsafe.Pointer(&ev)), 2000, 0, uintptr(unsafe.Pointer(&got))); r == 0 {
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return "", nil
		}
		return "", fmt.Errorf("the System log could not be read: %w", err)
	}
	defer procEvtClose.Call(ev)
	var used, props uint32
	procEvtRender.Call(0, ev, evtRenderEventXML, 0, 0, uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if used == 0 || used > 1<<20 {
		return "", errors.New("an event in the System log could not be rendered")
	}
	buf := make([]uint16, (used+1)/2)
	if r, _, err := procEvtRender.Call(0, ev, evtRenderEventXML, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props))); r == 0 {
		return "", fmt.Errorf("an event in the System log could not be rendered: %w", err)
	}
	return windows.UTF16ToString(buf), nil
}

// startRefusedNoGrant says whether e is a start failure for the missing
// privilege: event 7000 whose error insert is %%1314.
func startRefusedNoGrant(e scmEvent) bool {
	if e.ID != eventStartFailed || len(e.Params) < 2 {
		return false
	}
	v := strings.TrimSpace(e.Params[1])
	return v == "%%"+strconv.Itoa(errPrivilegeNotHeld)
}

// statusMissingGrant says, from any account, when pairing n's service is
// stopped and its newest start failure is one refused for want of the
// privilege install grants it (AGENT-PLAN A5.5: the service manager
// refuses the start with error 1314, event 7000), newer than anything the
// service wrote itself, with exit status 1. A log that can't be read is
// said too, only when the service is stopped. The text is owed.
func statusMissingGrant(n string, stdout, stderr io.Writer) int {
	st, err := serviceState(n)
	if err != nil || st != windows.SERVICE_STOPPED {
		return 0
	}
	e, found, err := lastStartFailure(n)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent status: whether pairing %s's service was refused a start could not be read from the System log: %v\n", n, err)
		return 1
	}
	if !found || !startRefusedNoGrant(e) || !sameService(e, n) {
		return 0
	}
	own, err := lastOwnEvent(n)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent status: whether pairing %s's service has run since a refused start could not be read from the Application log: %v\n", n, err)
		return 1
	}
	if own.After(e.Time) {
		return 0
	}
	fmt.Fprintf(stdout, "The connector service for pairing %s can't start: Windows refuses it because its account no longer holds the right \"Replace a process level token\" (SeAssignPrimaryTokenPrivilege, Windows error %d), which install gave it. An administrator gives it back by running `vettid-agent install --repair --name %s` from the installed program.\n", n, errPrivilegeNotHeld, n)
	return 1
}
