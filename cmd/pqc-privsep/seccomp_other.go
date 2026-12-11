//go:build darwin || windows

package main

import "log"

func restrictUnix() error {
	log.Print("Linux seccomp is not available on this platform: OS role accounts and endpoint ACLs are required; network sandbox is not enforced by this process")
	return nil
}
