//go:build !windows

package main

import (
	"log"
	"os"
	"syscall"
)

var shutdownSignals = []os.Signal{os.Interrupt, syscall.SIGTERM}

// restartProcess re-executes the current binary with the original arguments so
// configuration file changes take effect.
func restartProcess() {
	exe, err := os.Executable()
	if err != nil {
		log.Printf("restart failed: %v", err)
		return
	}
	if err := syscall.Exec(exe, os.Args, os.Environ()); err != nil {
		log.Printf("restart exec failed: %v", err)
	}
}
