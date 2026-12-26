//go:build windows

package main

import (
	"log"
	"os"
	"os/exec"
)

var shutdownSignals = []os.Signal{os.Interrupt}

// restartProcess spawns a detached replacement process and exits the current
// one. Windows cannot replace the running image with syscall.Exec.
func restartProcess() {
	exe, err := os.Executable()
	if err != nil {
		log.Printf("restart failed: %v", err)
		return
	}
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = os.Environ()
	if err := cmd.Start(); err != nil {
		log.Printf("restart failed: %v", err)
		return
	}
	_ = cmd.Process.Release()
	os.Exit(0)
}
