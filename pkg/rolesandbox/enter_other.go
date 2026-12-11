//go:build !linux

package rolesandbox

import "errors"

func enter(Policy) error {
	return errors.New("this binary has no verified in-process sandbox backend for the current OS")
}
