//go:build devstack

package guard_test

import (
	"fmt"

	"github.com/vettid/vettid-agent/internal/devstack/testdata/guard"
)

func printX() { fmt.Println(guard.Name) }
