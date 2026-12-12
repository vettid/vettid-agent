//go:build !windows && !unix

package files

import "errors"

type folder struct{}

func openFolder(string) (*folder, error) {
	return nil, errors.New("writing output files is not supported here")
}

func (*folder) close() {}

func (*folder) create(string, []byte) error { return errors.New("not supported") }
