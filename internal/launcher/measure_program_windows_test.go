//go:build windows

package launcher

// (measurement branch, not for merge) The program's measurement modes,
// in VETTID_MEASURE_PROGRAM:
//   - sleep: wait VETTID_MEASURE_SLEEP_MS and exit;
//   - report: print where "." is (its id, opened by the relative path, and
//     the working folder's path) and the same for a child started with
//     no working folder given (it inherits the program's);
//   - leaf: print where "." is.

import (
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
)

type whereFacts struct {
	CwdID    string      `json:"cwd_id"`
	Cwd      string      `json:"cwd"`
	Err      string      `json:"err,omitempty"`
	Child    *whereFacts `json:"child,omitempty"`
	ChildErr string      `json:"child_err,omitempty"`
}

func where() whereFacts {
	var f whereFacts
	f.Cwd, _ = os.Getwd()
	h, err := windows.CreateFile(windows.StringToUTF16Ptr("."), windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		f.Err = "opening .: " + err.Error()
		return f
	}
	defer windows.CloseHandle(h)
	if f.CwdID, err = fileID(h); err != nil {
		f.Err = err.Error()
	}
	return f
}

func measureProgram(mode string) int {
	switch mode {
	case "sleep":
		ms, _ := strconv.Atoi(os.Getenv("VETTID_MEASURE_SLEEP_MS"))
		time.Sleep(time.Duration(ms) * time.Millisecond)
		return 0
	case "leaf":
		_ = json.NewEncoder(os.Stdout).Encode(where())
		return 0
	case "report":
		f := where()
		self, err := os.Executable()
		if err == nil {
			cmd := exec.Command(self) // Dir "": no working folder given
			cmd.Env = append(os.Environ(), "VETTID_MEASURE_PROGRAM=leaf")
			var out []byte
			if out, err = cmd.Output(); err == nil {
				var c whereFacts
				if err = json.Unmarshal(out, &c); err == nil {
					f.Child = &c
				}
			}
		}
		if err != nil {
			f.ChildErr = err.Error()
		}
		_ = json.NewEncoder(os.Stdout).Encode(f)
		return 0
	}
	return 2
}
