//go:build !unix

package store

import "errors"

func lockFile(string) (func(), error) {
	return nil, errors.New("the tamper-evident store needs a unix platform (file lock)")
}
